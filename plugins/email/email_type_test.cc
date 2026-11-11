#include "email/email_type.h"

#include <sys/stat.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_type.h"
#include "core/clock.h"
#include "email/base64.h"
#include "email/smtp_request.h"
#include "email/smtp_session.h"
#include "modules/sinks/channel.h"
#include "modules/sinks/notification.h"
#include "openwrt/uloop.h"
#include "tests/support/manual_clock.h"
#include "tests/support/run_loop.h"
#include "tests/support/temp_dir.h"

namespace marmot::email {
namespace {

using Outcome = DeliveryResult::Outcome;

/// Valid options for a channel.
ChannelOptions options() {
    return ChannelOptions{{"server", {"smtp.example.com"}},
                          {"username", {"router@example.com"}},
                          {"password", {"pw-secret"}},
                          {"from", {"router@example.com"}},
                          {"to", {"admin@example.com", "ops@example.com"}}};
}

/// Returns the options with the option @p name set to @p values, or removed if there are none.
ChannelOptions with(const std::string& name, std::vector<std::string> values) {
    ChannelOptions changed = options();
    if (values.empty()) {
        changed.erase(name);
    } else {
        changed[name] = std::move(values);
    }
    return changed;
}

/// Returns why @p given is refused, empty if it is not.
std::string refusal(const ChannelOptions& given) {
    test::ManualClock clock;
    const EmailType type(clock);
    const auto result = type.check(given);
    return result ? "" : result.error();
}

TEST_CASE("the options of an e-mail channel are checked", "[email]") {
    CHECK(refusal(options()).empty());
    CHECK(refusal(with("security", {"tls"})).empty());
    CHECK(refusal(with("security", {"starttls"})).empty());
    CHECK(refusal(with("port", {"1"})).empty());
    CHECK(refusal(with("port", {"65535"})).empty());
    CHECK(refusal(with("to", {"a@b.example"})).empty());
}

TEST_CASE("an option that is missing or wrong is refused with its name", "[email]") {
    CHECK(refusal(with("server", {})) == "option server is required");
    CHECK(refusal(with("server", {""})) == "option server is required");
    CHECK(refusal(with("server", {"a", "b"})) == "option server must be given once");
    CHECK(refusal(with("server", {"not a host"})) == "option server must be a host name");
    for (const std::string& address :
         std::vector<std::string>{"192.0.2.1", "2001:db8::1", "[::1]"}) {
        CHECK(refusal(with("server", {address})) == "option server must be a host name");
    }
    CHECK(refusal(with("security", {"plain"})) == "option security must be starttls or tls");
    CHECK(refusal(with("security", {"tls", "tls"})) == "option security must be given once");
    CHECK(refusal(with("security", {""})) == "option security is required");
    for (const std::string& port : std::vector<std::string>{"0", "65536", "x", "-1", "587 ", ""}) {
        CHECK_FALSE(refusal(with("port", {port})).empty());
    }
    CHECK(refusal(with("port", {"1", "2"})) == "option port must be given once");
}

TEST_CASE("the login and the addresses are checked", "[email]") {
    CHECK(refusal(with("username", {})) == "option username is required");
    CHECK(refusal(with("password", {})) == "option password is required");
    CHECK(refusal(with("username", {std::string(129, 'u')})) ==
          "option username must be at most 128 bytes");
    CHECK(refusal(with("password", {std::string(129, 'p')})) ==
          "option password must be at most 128 bytes");
    CHECK(refusal(with("username", {std::string(128, 'u')})).empty());
    CHECK(refusal(with("password", {std::string(128, 'p')})).empty());
    CHECK(refusal(with("password", {"a", "b"})) == "option password must be given once");
    CHECK(refusal(with("from", {})) == "option from is required");
    CHECK(refusal(with("from", {"nobody"})) == "option from must be an e-mail address");
    CHECK(refusal(with("from", {"a@b.example", "c@d.example"})) ==
          "option from must be given once");
    CHECK(refusal(with("to", {})) == "option to must be a list of 1 to 10 e-mail addresses");
    CHECK(refusal(with("to", {"a@b.example", "nobody"})) ==
          "option to must be a list of 1 to 10 e-mail addresses");
}

TEST_CASE("up to ten recipients are accepted", "[email]") {
    std::vector<std::string> ten;
    ten.reserve(11);
    for (int i = 0; i < 10; ++i) {
        ten.push_back("user" + std::to_string(i) + "@example.com");
    }
    CHECK(refusal(with("to", ten)).empty());
    ten.emplace_back("one-more@example.com");
    CHECK_FALSE(refusal(with("to", ten)).empty());
}

TEST_CASE("no message about the options holds a value", "[email]") {
    ChannelOptions bad = options();
    bad["password"] = {"pw-secret", "pw-secret-2"};
    CHECK(refusal(bad).find("secret") == std::string::npos);
    bad = options();
    bad["server"] = {"secret host"};
    bad["from"] = {"secret"};
    CHECK(refusal(bad).find("secret") == std::string::npos);
    bad = options();
    bad["to"] = {"secret"};
    CHECK(refusal(bad).find("secret") == std::string::npos);
    bad = options();
    bad["port"] = {"secret"};
    CHECK(refusal(bad).find("secret") == std::string::npos);
    bad = options();
    bad["security"] = {"secret"};
    CHECK(refusal(bad).find("secret") == std::string::npos);
}

/// Returns the time at @p hour o'clock UTC on 2027-01-15.
Clock::WallTime at(int hour) {
    const std::chrono::year_month_day day = std::chrono::year(2027) / 1 / 15;
    return std::chrono::sys_days(day) + std::chrono::hours(hour);
}

/// A type with the clock at 2027-01-15 08:00:00 UTC and the numbers 0x1234 and 0xabcd for the ids.
struct Fixture {
    Fixture() { clock.setWallTime(at(8)); }

    test::ManualClock clock;
    uint64_t next = 0x1234;  ///< The next number of the Message-ID.
    EmailType type{clock, "/nonexistent", [this] {
                       const uint64_t id = next;
                       next = 0xabcd;
                       return id;
                   }};
};

/// Returns the notification of a new device.
Notification device() {
    Notification n;
    n.kind = NotificationKind::kFiring;
    n.title = "New device";
    n.summary = "New device 192.168.1.23";
    n.severity = Severity::kWarning;
    n.peak = Severity::kWarning;
    n.type = "new_device";
    n.subject = "kitchen-tv (02:00:00:00:00:01)";
    n.subject_name = "kitchen-tv";
    n.details = {{"ip", "192.168.1.23"}, {"vendor", "Caf\xc3\xa9 Inc."}};
    n.time = at(7);
    n.router = "router1";
    return n;
}

TEST_CASE("a message is rendered as a whole, header and body", "[email]") {
    Fixture f;
    const std::string expected =
        "From: router@example.com\r\n"
        "To: admin@example.com, ops@example.com\r\n"
        "Subject: =?UTF-8?B?" +
        base64Encode("New device (kitchen-tv)") +
        "?=\r\n"
        "Date: Fri, 15 Jan 2027 08:00:00 +0000\r\n"
        "Message-ID: <1234abcd@router1>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=UTF-8\r\n"
        "Content-Transfer-Encoding: quoted-printable\r\n"
        "\r\n"
        "New device 192.168.1.23\r\n"
        "\r\n"
        "Severity: warning\r\n"
        "Subject: kitchen-tv (02:00:00:00:00:01)\r\n"
        "ip: 192.168.1.23\r\n"
        "vendor: Caf=C3=A9 Inc.\r\n"
        "Time: 2027-01-15 07:00:00 UTC\r\n"
        "Router: router1\r\n";
    CHECK(f.type.render(options(), device()) == expected);
}

TEST_CASE("the subject says if the alert resolved or changed", "[email]") {
    Fixture f;
    Notification n = device();
    n.subject_name.clear();
    n.kind = NotificationKind::kResolved;
    CHECK(f.type.render(options(), n).find(base64Encode("Resolved: New device")) !=
          std::string::npos);
    n.kind = NotificationKind::kChanged;
    CHECK(f.type.render(options(), n).find(base64Encode("Changed: New device")) !=
          std::string::npos);
}

TEST_CASE("a subject is cut to 200 bytes without splitting a character", "[email]") {
    Fixture f;
    Notification n = device();
    n.subject_name.clear();
    n.title = std::string(199, 'a') + "\xc3\xa9";
    const std::string message = f.type.render(options(), n);
    CHECK(message.find(base64Encode(std::string(199, 'a').substr(0, 39))) != std::string::npos);
    CHECK(message.find(base64Encode("\xc3\xa9")) == std::string::npos);
    // A control character in the title becomes a space.
    n.title = "a\tb";
    CHECK(f.type.render(options(), n).find(base64Encode("a b")) != std::string::npos);
}

TEST_CASE("a message has a Date only when the wall time is usable", "[email]") {
    Fixture f;
    Notification n = device();
    n.time = std::nullopt;
    const std::string message = f.type.render(options(), n);
    CHECK(message.find("Date:") == std::string::npos);
    CHECK(message.find("Message-ID:") != std::string::npos);
    CHECK(message.find("Time:") == std::string::npos);
}

TEST_CASE("the Message-ID has the name of the router if it can be in one", "[email]") {
    Fixture f;
    Notification n = device();
    n.router = "bad name!";
    CHECK(f.type.render(options(), n).find("Message-ID: <1234abcd@marmot.invalid>\r\n") !=
          std::string::npos);
    n.router = "";
    f.next = 0x1;
    CHECK(f.type.render(options(), n).find("Message-ID: <1abcd@marmot.invalid>\r\n") !=
          std::string::npos);
}

TEST_CASE("text from the network cannot add a header or a line to the message", "[email]") {
    Fixture f;
    Notification n = device();
    n.title = "x\r\nBcc: evil@example.com";
    n.subject_name = "name\r\nBcc: evil@example.com";
    n.summary = "line\r\nBcc: evil@example.com\n.\nQUIT";
    n.subject = "a\rb\nc";
    n.details = {{"k\r\nBcc: x", "v\r\n.\r\nRCPT TO:<evil@example.com>"}};
    n.router = "r\r\nBcc: evil";
    const std::string message = f.type.render(options(), n);
    const size_t body = message.find("\r\n\r\n");
    REQUIRE(body != std::string::npos);
    CHECK(message.substr(0, body).find("Bcc") == std::string::npos);
    CHECK(message.substr(0, body).find("evil") == std::string::npos);
    // The body has no line that is made by the text, because the line ends were replaced.
    const std::string text = message.substr(body + 4);
    CHECK(text.find("\r\nBcc") == std::string::npos);
    CHECK(text.find("\r\n.\r\n") == std::string::npos);
    CHECK(text.find("\r\nQUIT") == std::string::npos);
    CHECK(text.find("\r\nRCPT") == std::string::npos);
    CHECK(text.starts_with("line  Bcc: evil@example.com . QUIT\r\n"));
}

TEST_CASE("text that is not UTF-8 is replaced", "[email]") {
    Fixture f;
    Notification n = device();
    n.summary = "bad \xff\xfe byte";
    const std::string message = f.type.render(options(), n);
    CHECK(message.find("bad ?? byte") != std::string::npos);
}

TEST_CASE("the lines of a message are short and the size is bounded", "[email]") {
    Fixture f;
    Notification n = device();
    n.title = std::string(5000, 'T');
    n.summary = std::string(5000, '\xc3');
    n.subject = std::string(5000, 'S');
    n.subject_name = std::string(5000, 'N');
    n.router = std::string(5000, 'R');
    for (int i = 0; i < 100; ++i) {
        n.details.push_back({std::string(500, 'k'), std::string(5000, '\xe2')});
    }
    ChannelOptions ten = options();
    ten["to"].clear();
    for (int i = 0; i < 10; ++i) {
        ten["to"].push_back(std::string(30, 'u') + std::to_string(i) + "@example.com");
    }
    const std::string message = f.type.render(ten, n);
    CHECK(message.size() < 16 * 1024);
    size_t start = 0;
    bool folded = false;
    for (size_t end = message.find("\r\n"); end != std::string::npos;
         end = message.find("\r\n", start)) {
        const std::string line = message.substr(start, end - start);
        CHECK(line.size() <= 78);
        folded = folded || line.starts_with(" u");
        start = end + 2;
    }
    // The list of addresses is folded between the addresses.
    CHECK(folded);
}

/// A helper that is a script, which keeps the request that it got and prints an answer.
struct Helper {
    /// Makes the script, which prints @p answer.
    explicit Helper(const std::string& answer) : path(dir.file("helper.sh")) {
        dir.write("helper.sh", "#!/bin/sh\ncat > '" + dir.file("request.json") +
                                   "'\nprintf '%s' '" + answer + "'\n");
        chmod(path.c_str(), 0755);
    }

    /// Returns what the helper got.
    std::string request() const {
        std::ifstream file(dir.file("request.json"));
        return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    }

    test::TempDir dir;  ///< Holds the script and the request.
    std::string path;   ///< The script.
};

/// Delivers @p message on @p type and returns the end, after the loop ran. A delivery that did not
/// end is a drop that says so.
DeliveryResult deliverOn(EmailType& type, const ChannelOptions& given, const std::string& message) {
    std::optional<DeliveryResult> result;
    const auto delivery =
        type.deliver(given, message, [&](DeliveryResult r) { result = std::move(r); });
    test::runUntil([&] { return result.has_value(); });
    return result.value_or(
        DeliveryResult{.outcome = Outcome::kDropped, .error = "no end", .wait = {}});
}

TEST_CASE("a delivery sends the request to the helper and reports its answer", "[email]") {
    const auto loop = Uloop::create().value();
    test::ManualClock clock;
    const Helper helper(R"({"outcome":"delivered","error":""})");
    EmailType type(clock, helper.path);
    const auto result = deliverOn(type, with("security", {"tls"}), "Subject: x\r\n\r\nbody\r\n");
    CHECK(result.outcome == Outcome::kDelivered);

    const auto sent = parseSmtpRequest(helper.request());
    REQUIRE(sent.has_value());
    const SmtpRequest request = sent.value_or(SmtpRequest{});
    CHECK(request.server == "smtp.example.com");
    CHECK(request.port == 465);
    CHECK(request.implicit_tls);
    CHECK(request.username == "router@example.com");
    CHECK(request.password == "pw-secret");
    CHECK(request.from == "router@example.com");
    CHECK(request.to == std::vector<std::string>{"admin@example.com", "ops@example.com"});
    CHECK(request.message == "Subject: x\r\n\r\nbody\r\n");
}

TEST_CASE("the port is by the security unless the option says", "[email]") {
    const auto loop = Uloop::create().value();
    test::ManualClock clock;
    const Helper helper(R"({"outcome":"delivered","error":""})");
    EmailType type(clock, helper.path);
    deliverOn(type, options(), "m");
    CHECK(parseSmtpRequest(helper.request()).value_or(SmtpRequest{}).port == 587);
    deliverOn(type, with("port", {"2525"}), "m");
    CHECK(parseSmtpRequest(helper.request()).value_or(SmtpRequest{}).port == 2525);
}

TEST_CASE("a retry and a drop of the helper come through with their text", "[email]") {
    const auto loop = Uloop::create().value();
    test::ManualClock clock;
    {
        const Helper helper(R"json({"outcome":"retry","error":"SMTP greeting refused (421)"})json");
        EmailType type(clock, helper.path);
        const auto result = deliverOn(type, options(), "m");
        CHECK(result.outcome == Outcome::kRetry);
        CHECK(result.error == "SMTP greeting refused (421)");
    }
    const Helper helper(R"json({"outcome":"dropped","error":"SMTP recipient rejected (550)"})json");
    EmailType type(clock, helper.path);
    const auto result = deliverOn(type, options(), "m");
    CHECK(result.outcome == Outcome::kDropped);
    CHECK(result.error == "SMTP recipient rejected (550)");
}

TEST_CASE("a helper that fails or answers garbage is a retry with a fixed error", "[email]") {
    const auto loop = Uloop::create().value();
    test::ManualClock clock;
    for (const std::string& answer : std::vector<std::string>{"", "garbage", "{}"}) {
        const Helper helper(answer);
        EmailType type(clock, helper.path);
        const auto result = deliverOn(type, options(), "m");
        CHECK(result.outcome == Outcome::kRetry);
        CHECK(result.error == "the SMTP helper failed");
    }
    EmailType missing(clock, "/nonexistent/marmot-smtp");
    const auto result = deliverOn(missing, options(), "m");
    CHECK(result.outcome == Outcome::kRetry);
    CHECK(result.error == "the SMTP helper failed");
}

TEST_CASE("destroying a delivery cancels it and the callback never comes", "[email]") {
    const auto loop = Uloop::create().value();
    test::ManualClock clock;
    const Helper helper(R"({"outcome":"delivered","error":""})");
    EmailType type(clock, helper.path);
    bool called = false;
    auto delivery = type.deliver(options(), "m", [&](const DeliveryResult&) { called = true; });
    CHECK_FALSE(called);
    delivery.reset();
    test::runFor(std::chrono::milliseconds{300});
    CHECK_FALSE(called);
}

TEST_CASE("the callback is not called from deliver and may destroy the delivery", "[email]") {
    const auto loop = Uloop::create().value();
    test::ManualClock clock;
    EmailType missing(clock, "/nonexistent/marmot-smtp");
    std::unique_ptr<Delivery> delivery;
    bool called = false;
    delivery = missing.deliver(options(), "m", [&](const DeliveryResult&) {
        called = true;
        delivery.reset();
    });
    CHECK_FALSE(called);
    REQUIRE(test::runUntil([&] { return called; }));
    CHECK(delivery == nullptr);
}

}  // namespace
}  // namespace marmot::email
