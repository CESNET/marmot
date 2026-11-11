#include "email/smtp_session.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"
#include "email/base64.h"
#include "email/smtp_timeouts.h"

namespace marmot::email {
namespace {

using Outcome = SmtpResult::Outcome;

/// A piece of what the server sends: bytes, or the failure of the transport.
struct Event {
    std::string data;                     ///< The bytes, if there is no error.
    std::optional<TransportError> error;  ///< The failure that read() returns instead.
};

/// A server that answers from a script. A command, which is the first word of a line, takes the
/// next answer that was scripted for it. A command without an answer gets none, so that read()
/// times out.
class FakeServer final : public SmtpTransport {
  public:
    /// Scripts the answer of the next @p command (`EHLO`, `STARTTLS`, `AUTH`, `MAIL`, `RCPT`,
    /// `DATA`, `.` for the end of the message and `QUIT`, `` for the greeting) as the pieces of
    /// @p pieces.
    void say(const std::string& command, std::vector<std::string> pieces) {
        std::vector<Event> events;
        events.reserve(pieces.size());
        for (std::string& piece : pieces) {
            events.push_back(Event{.data = std::move(piece), .error = std::nullopt});
        }
        script_[command].push_back(std::move(events));
    }

    /// Scripts the answer of the next @p command as the failure @p error of the transport.
    void fail(const std::string& command, TransportError error) {
        script_[command].push_back({Event{.data = "", .error = error}});
    }

    std::expected<void, TransportError> connect(const std::string& host, uint16_t port, bool tls,
                                                Duration timeout) override {
        log.push_back("connect " + host + ":" + std::to_string(port) + (tls ? " tls" : ""));
        budget += timeout;
        greeting_next_ = true;
        if (connect_error) {
            return std::unexpected(*connect_error);
        }
        queueAnswer("");
        return {};
    }

    std::expected<std::string, TransportError> read(Duration timeout) override {
        // The greeting is the only wait that does not start with a write.
        if (greeting_next_) {
            budget += timeout;
            greeting_next_ = false;
        }
        if (incoming_.empty()) {
            return std::unexpected(TransportError::kTimeout);
        }
        Event event = std::move(incoming_.front());
        incoming_.pop_front();
        if (event.error) {
            return std::unexpected(*event.error);
        }
        return event.data;
    }

    std::expected<void, TransportError> write(std::string_view data, Duration timeout) override {
        budget += timeout;
        greeting_next_ = false;
        if (in_data_) {
            in_data_ = false;
            if (write_error_on == ".") {
                return std::unexpected(TransportError::kNetwork);
            }
            message = std::string(data);
            log.emplace_back(".");
            queueAnswer(".");
            return {};
        }
        std::string line(data);
        line.erase(line.size() - 2);
        log.push_back(line);
        const std::string command = line.substr(0, line.find(' '));
        if (command == write_error_on) {
            return std::unexpected(TransportError::kNetwork);
        }
        in_data_ = command == "DATA";
        queueAnswer(command);
        return {};
    }

    std::expected<std::string, TransportError> localAddress() override {
        if (local_address_error) {
            return std::unexpected(*local_address_error);
        }
        return "[192.0.2.7]";
    }

    std::expected<void, TransportError> startTls(const std::string& host,
                                                 Duration timeout) override {
        log.push_back("tls " + host);
        budget += timeout;
        if (tls_error) {
            return std::unexpected(*tls_error);
        }
        return {};
    }

    std::vector<std::string> log;                       ///< What happened, in order.
    std::string message;                                ///< The body that was sent after DATA.
    std::optional<TransportError> connect_error;        ///< Makes connect() fail.
    std::optional<TransportError> local_address_error;  ///< Makes localAddress() fail.
    std::optional<TransportError> tls_error;            ///< Makes startTls() fail.
    std::string write_error_on;                         ///< A command whose write fails.
    Duration budget{};  ///< The waits that the session asked for, a step counted once.

  private:
    /// Moves the next scripted answer for @p command to what read() returns.
    void queueAnswer(const std::string& command) {
        auto& answers = script_[command];
        if (answers.empty()) {
            return;
        }
        for (Event& event : answers.front()) {
            incoming_.push_back(std::move(event));
        }
        answers.pop_front();
    }

    std::map<std::string, std::deque<std::vector<Event>>> script_;  ///< The answers.
    std::deque<Event> incoming_;                                    ///< What read() returns.
    bool in_data_ = false;        ///< The next write is the body of the message.
    bool greeting_next_ = false;  ///< The next read is the one for the greeting.
};

/// What the happy path says, with one answer that may be replaced.
struct Script {
    bool starttls = true;  ///< The connection starts plain and the server offers STARTTLS.
    std::string fail_command = "-";  ///< The command whose first answer is @p fail_answer.
    std::string fail_answer;         ///< The answer that replaces the right one.
};

/// Returns the script of a server that gives @p answer to @p command and else the right ones.
Script failing(const std::string& command, const std::string& answer) {
    return Script{.starttls = true, .fail_command = command, .fail_answer = answer};
}

/// Scripts a server that accepts a message for two recipients, as @p script says.
void happy(FakeServer& server, const Script& script = {}, size_t recipients = 2) {
    bool replaced = false;
    const auto say = [&](const std::string& command, const std::string& answer) {
        if (!replaced && command == script.fail_command) {
            replaced = true;
            server.say(command, {script.fail_answer});
        } else {
            server.say(command, {answer});
        }
    };
    say("", "220 hello\r\n");
    if (script.starttls) {
        say("EHLO", "250-mail\r\n250-STARTTLS\r\n250 SIZE 100\r\n");
        say("STARTTLS", "220 go ahead\r\n");
    }
    say("EHLO", "250-mail\r\n250 AUTH LOGIN PLAIN\r\n");
    say("AUTH", "235 welcome\r\n");
    say("MAIL", "250 ok\r\n");
    for (size_t i = 0; i < recipients; ++i) {
        say("RCPT", i == 0 ? "250 ok\r\n" : "251 will forward\r\n");
    }
    say("DATA", "354 go on\r\n");
    say(".", "250 queued\r\n");
    say("QUIT", "221 bye\r\n");
}

/// Returns a request for two recipients.
SmtpRequest request(bool implicit_tls = false) {
    SmtpRequest r;
    r.server = "smtp.example.com";
    r.port = implicit_tls ? 465 : 587;
    r.implicit_tls = implicit_tls;
    r.username = "router@example.com";
    r.password = "s3cret";
    r.from = "router@example.com";
    r.to = {"a@example.com", "b@example.com"};
    r.message = "Subject: x\r\n\r\n.dot\r\nbody\r\n";
    return r;
}

/// Runs a session for @p r on @p server.
SmtpResult run(FakeServer& server, const SmtpRequest& r = request()) {
    return SmtpSession(server).run(r);
}

TEST_CASE("a message is delivered over STARTTLS, step by step", "[smtp]") {
    FakeServer server;
    happy(server);
    const SmtpResult result = run(server);
    CHECK(result.outcome == Outcome::kDelivered);
    CHECK(result.error.empty());
    const std::string auth =
        "AUTH PLAIN " + base64Encode(std::string("\0router@example.com\0s3cret", 26));
    CHECK(server.log ==
          std::vector<std::string>{"connect smtp.example.com:587", "EHLO [192.0.2.7]", "STARTTLS",
                                   "tls smtp.example.com", "EHLO [192.0.2.7]", auth,
                                   "MAIL FROM:<router@example.com>", "RCPT TO:<a@example.com>",
                                   "RCPT TO:<b@example.com>", "DATA", ".", "QUIT"});
    // The line that starts with a dot got another one, and the end is the line with one dot.
    CHECK(server.message == "Subject: x\r\n\r\n..dot\r\nbody\r\n.\r\n");
}

TEST_CASE("the AUTH command of the longest login is within the limit of a command line", "[smtp]") {
    FakeServer server;
    happy(server);
    SmtpRequest r = request();
    r.username = std::string(128, 'u');
    r.password = std::string(128, 'p');
    CHECK(run(server, r).outcome == Outcome::kDelivered);
    bool seen = false;
    for (const std::string& line : server.log) {
        // RFC 5321 allows 512 bytes with the line end.
        CHECK(line.size() + 2 <= 512);
        seen = seen || (line.starts_with("AUTH PLAIN ") && line.size() > 300);
    }
    CHECK(seen);
}

TEST_CASE("the client calls itself by the address of its connection", "[smtp]") {
    FakeServer server;
    happy(server);
    CHECK(run(server).outcome == Outcome::kDelivered);
    CHECK(std::ranges::count(server.log, "EHLO [192.0.2.7]") == 2);

    FakeServer failing;
    happy(failing);
    failing.local_address_error = TransportError::kNetwork;
    const SmtpResult result = run(failing);
    CHECK(result.outcome == Outcome::kRetry);
    CHECK(result.error == "network error while talking to the SMTP server");
}

TEST_CASE("implicit TLS has no STARTTLS and checks AUTH in the first EHLO", "[smtp]") {
    FakeServer server;
    happy(server, Script{.starttls = false, .fail_command = "-", .fail_answer = ""});
    const SmtpResult result = run(server, request(true));
    CHECK(result.outcome == Outcome::kDelivered);
    CHECK(server.log.front() == "connect smtp.example.com:465 tls");
    CHECK(server.log[1] == "EHLO [192.0.2.7]");
    CHECK(server.log[2].starts_with("AUTH PLAIN "));
}

TEST_CASE("a message that ends without a line end gets one before the dot", "[smtp]") {
    FakeServer server;
    happy(server);
    SmtpRequest r = request();
    r.message = "Subject: x\r\n\r\nbody";
    CHECK(run(server, r).outcome == Outcome::kDelivered);
    CHECK(server.message == "Subject: x\r\n\r\nbody\r\n.\r\n");
}

TEST_CASE("replies of several lines and in pieces are put together", "[smtp]") {
    FakeServer server;
    server.say("", {"22", "0 hel", "lo\r\n"});
    server.say("EHLO", {"250-mail\r\n250-STAR", "TTLS\r\n250 ", "SIZE 1\r\n"});
    server.say("STARTTLS", {"220 go\r", "\n"});
    server.say("EHLO", {"250-mail\r\n250-8BITMIME\r\n250 auth plain login\r\n"});
    server.say("AUTH", {"235 ok\r\n"});
    server.say("MAIL", {"250 ok\r\n"});
    server.say("RCPT", {"250 ok\r\n"});
    server.say("RCPT", {"250 ok\r\n"});
    server.say("DATA", {"354 go\r\n"});
    server.say(".", {"250 ", "ok\r\n"});
    CHECK(run(server).outcome == Outcome::kDelivered);
}

TEST_CASE("a capability line with bytes outside of ASCII does no harm", "[smtp]") {
    FakeServer server;
    server.say("", {"220 hi\r\n"});
    server.say("EHLO", {"250-mail\r\n250-\xff\xfe\x80\r\n250-starttls\r\n250 SIZE 1\r\n"});
    server.say("STARTTLS", {"220 go\r\n"});
    server.say("EHLO", {"250-\xc3\xa9\r\n250-\xff auth\r\n250 auth \xff plain login\r\n"});
    server.say("AUTH", {"235 ok\r\n"});
    server.say("MAIL", {"250 ok\r\n"});
    server.say("RCPT", {"250 ok\r\n"});
    server.say("RCPT", {"250 ok\r\n"});
    server.say("DATA", {"354 go\r\n"});
    server.say(".", {"250 ok\r\n"});
    // The capabilities are matched in any case, and the odd bytes are only ignored.
    CHECK(run(server).outcome == Outcome::kDelivered);
}

TEST_CASE("a reply that is not valid is a retry", "[smtp]") {
    const std::string long_line = std::string(1001, 'x');
    std::string many;
    for (int i = 0; i < 101; ++i) {
        many += "250-line\r\n";
    }
    const std::vector<std::string> bads{long_line,    "250-a\r\n251 b\r\n", "hello\r\n",
                                        "25x ok\r\n", "2500 ok\r\n",        many + "250 end\r\n"};
    for (const std::string& bad : bads) {
        FakeServer server;
        server.say("", {bad});
        const SmtpResult result = run(server);
        CHECK(result.outcome == Outcome::kRetry);
        CHECK(result.error == "the SMTP server sent a reply that is not valid");
    }
}

TEST_CASE("a reply of one hundred lines is accepted, and so is a bare line feed", "[smtp]") {
    std::string many;
    for (int i = 0; i < 99; ++i) {
        many += "250-line\r\n";
    }
    FakeServer server;
    server.say("", {"220 hi\n"});
    server.say("EHLO", {many + "250 STARTTLS\r\n"});
    server.say("STARTTLS", {"220 go\r\n"});
    server.say("EHLO", {"250 AUTH PLAIN\r\n"});
    server.say("AUTH", {"535 no\r\n"});
    CHECK(run(server).error == "SMTP authentication rejected (535)");
}

TEST_CASE("a server without STARTTLS or without AUTH PLAIN is a drop", "[smtp]") {
    SECTION("no STARTTLS") {
        FakeServer server;
        server.say("", {"220 hi\r\n"});
        server.say("EHLO", {"250-mail\r\n250 AUTH PLAIN\r\n"});
        const SmtpResult result = run(server);
        CHECK(result.outcome == Outcome::kDropped);
        CHECK(result.error == "the SMTP server does not offer STARTTLS");
        CHECK(server.log.back() == "EHLO [192.0.2.7]");
    }
    SECTION("no AUTH PLAIN after TLS") {
        FakeServer server;
        server.say("", {"220 hi\r\n"});
        server.say("EHLO", {"250-mail\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n"});
        server.say("STARTTLS", {"220 go\r\n"});
        // What the server said before TLS does not count.
        server.say("EHLO", {"250-mail\r\n250 AUTH LOGIN\r\n"});
        const SmtpResult result = run(server);
        CHECK(result.outcome == Outcome::kDropped);
        CHECK(result.error == "the SMTP server does not offer AUTH PLAIN");
        for (const std::string& line : server.log) {
            CHECK_FALSE(line.starts_with("AUTH"));
        }
    }
    SECTION("no AUTH PLAIN with implicit TLS") {
        FakeServer server;
        server.say("", {"220 hi\r\n"});
        server.say("EHLO", {"250-mail\r\n250 AUTH LOGIN XOAUTH2\r\n"});
        const SmtpResult result = run(server, request(true));
        CHECK(result.outcome == Outcome::kDropped);
        CHECK(result.error == "the SMTP server does not offer AUTH PLAIN");
    }
}

TEST_CASE("data that follows the reply to STARTTLS ends the conversation", "[smtp]") {
    FakeServer server;
    server.say("", {"220 hi\r\n"});
    server.say("EHLO", {"250-mail\r\n250 STARTTLS\r\n"});
    server.say("STARTTLS", {"220 go\r\n250 AUTH PLAIN\r\n"});
    const SmtpResult result = run(server);
    CHECK(result.outcome == Outcome::kRetry);
    CHECK(result.error == "unexpected data before TLS");
    for (const std::string& line : server.log) {
        CHECK_FALSE(line.starts_with("tls"));
    }
}

TEST_CASE("a TLS session that is not valid ends the conversation before the password", "[smtp]") {
    const std::vector<std::pair<TransportError, std::string>> cases{
        {TransportError::kCertificate, "TLS certificate not valid for the server name"},
        {TransportError::kUntrusted, "TLS certificate not trusted"},
        {TransportError::kTlsHandshake, "TLS handshake failed"},
        {TransportError::kTlsUnavailable, "TLS is not available, libustream-ssl is missing"},
        {TransportError::kNoCertificates,
         "TLS is not available, there are no trusted CA certificates"},
        {TransportError::kUnexpectedData, "unexpected data before TLS"}};
    for (const auto& [error, text] : cases) {
        FakeServer server;
        happy(server);
        server.tls_error = error;
        const SmtpResult result = run(server);
        CHECK(result.outcome == Outcome::kRetry);
        CHECK(result.error == text);
        for (const std::string& line : server.log) {
            CHECK_FALSE(line.starts_with("AUTH"));
        }
    }
}

TEST_CASE("a refusal at each step is a drop for 5xx and a retry for 4xx", "[smtp]") {
    struct Case {
        std::string command;  ///< The command whose answer fails.
        bool starttls;        ///< Whether the connection is plain at first.
        std::string text;     ///< The step in the error.
    };
    const std::vector<Case> cases{
        {"", true, "greeting refused"},         {"EHLO", true, "EHLO rejected"},
        {"STARTTLS", true, "STARTTLS refused"}, {"AUTH", true, "authentication rejected"},
        {"MAIL", true, "sender rejected"},      {"RCPT", true, "recipient rejected"},
        {"DATA", true, "DATA refused"},         {".", true, "message rejected"},
        {"", false, "greeting refused"},        {"AUTH", false, "authentication rejected"}};
    for (const Case& c : cases) {
        for (const int code : {421, 450, 535, 554}) {
            FakeServer server;
            happy(server, Script{.starttls = c.starttls,
                                 .fail_command = c.command,
                                 .fail_answer = std::to_string(code) + " nope\r\n"});
            const SmtpResult result = run(server, request(!c.starttls));
            CHECK(result.outcome == (code >= 500 ? Outcome::kDropped : Outcome::kRetry));
            CHECK(result.error == "SMTP " + c.text + " (" + std::to_string(code) + ")");
        }
    }
}

TEST_CASE("a reply with a code that nobody expects is a retry", "[smtp]") {
    FakeServer server;
    happy(server, failing("MAIL", "250x\r\n"));
    CHECK(run(server).outcome == Outcome::kRetry);
    FakeServer other;
    happy(other, failing("MAIL", "354 what\r\n"));
    const SmtpResult result = run(other);
    CHECK(result.outcome == Outcome::kRetry);
    CHECK(result.error == "SMTP sender rejected (354)");
}

TEST_CASE("a recipient that is refused stops the conversation before DATA", "[smtp]") {
    FakeServer server;
    happy(server, failing("RCPT", "550 no such user\r\n"));
    const SmtpResult result = run(server);
    CHECK(result.error == "SMTP recipient rejected (550)");
    for (const std::string& line : server.log) {
        CHECK_FALSE(line == "DATA");
        CHECK_FALSE(line == "RCPT TO:<b@example.com>");
    }
}

TEST_CASE("an error never has what the server said, nor the credentials", "[smtp]") {
    FakeServer server;
    const std::string echoed = base64Encode(std::string("\0router@example.com\0s3cret", 26));
    happy(server, failing("AUTH", "535 " + echoed + " s3cret router@example.com\r\n"));
    const SmtpResult result = run(server);
    CHECK(result.error == "SMTP authentication rejected (535)");
    CHECK(result.error.find("s3cret") == std::string::npos);
    CHECK(result.error.find(echoed) == std::string::npos);
}

TEST_CASE("a failure of the transport is a retry with a text of its own", "[smtp]") {
    const std::vector<std::pair<TransportError, std::string>> cases{
        {TransportError::kConnect, "cannot connect to the SMTP server"},
        {TransportError::kTimeout, "the SMTP server did not answer in time"},
        {TransportError::kClosed, "the SMTP server closed the connection"},
        {TransportError::kNetwork, "network error while talking to the SMTP server"},
        {TransportError::kOverflow, "the SMTP server sent a reply that is not valid"},
        {TransportError::kCertificate, "TLS certificate not valid for the server name"}};
    for (const auto& [error, text] : cases) {
        FakeServer failing_connect;
        failing_connect.connect_error = error;
        CHECK(run(failing_connect).error == text);
        CHECK(run(failing_connect).outcome == Outcome::kRetry);

        FakeServer failing_read;
        failing_read.fail("", error);
        CHECK(run(failing_read).error == text);
    }
}

TEST_CASE("a connection that is lost after the dot is a retry, as is a silence", "[smtp]") {
    for (const TransportError error : {TransportError::kClosed, TransportError::kTimeout}) {
        FakeServer lost;
        lost.say("", {"220 hi\r\n"});
        lost.say("EHLO", {"250-mail\r\n250 STARTTLS\r\n"});
        lost.say("STARTTLS", {"220 go\r\n"});
        lost.say("EHLO", {"250 AUTH PLAIN\r\n"});
        lost.say("AUTH", {"235 ok\r\n"});
        lost.say("MAIL", {"250 ok\r\n"});
        lost.say("RCPT", {"250 ok\r\n"});
        lost.say("RCPT", {"250 ok\r\n"});
        lost.say("DATA", {"354 go\r\n"});
        lost.fail(".", error);
        const SmtpResult result = run(lost);
        CHECK(result.outcome == Outcome::kRetry);
        CHECK(result.error == (error == TransportError::kClosed
                                   ? "the SMTP server closed the connection"
                                   : "the SMTP server did not answer in time"));
    }
}

TEST_CASE("a command or a message that cannot be written is a retry", "[smtp]") {
    for (const std::string& command :
         std::vector<std::string>{"EHLO", "STARTTLS", "AUTH", "MAIL", "RCPT", "DATA", "."}) {
        FakeServer server;
        happy(server);
        server.write_error_on = command;
        const SmtpResult result = run(server);
        CHECK(result.outcome == Outcome::kRetry);
        CHECK(result.error == "network error while talking to the SMTP server");
    }
}

TEST_CASE("a failure of QUIT after the acceptance does not change the result", "[smtp]") {
    FakeServer server;
    happy(server);
    server.write_error_on = "QUIT";
    CHECK(run(server).outcome == Outcome::kDelivered);

    FakeServer silent;
    happy(silent);
    CHECK(run(silent).outcome == Outcome::kDelivered);
}

TEST_CASE("a request with a line end in an address is refused before any connection", "[smtp]") {
    const std::vector<std::string> bads{"a@example.com\r\nRCPT TO:<x@y>", "<a@example.com>",
                                        "a b@c", ""};
    for (const std::string& bad : bads) {
        FakeServer server;
        SmtpRequest r = request();
        r.to = {bad};
        const SmtpResult result = run(server, r);
        CHECK(result.outcome == Outcome::kDropped);
        CHECK(result.error == "the SMTP request is not valid");
        CHECK(server.log.empty());
    }
    FakeServer server;
    SmtpRequest r = request();
    r.from = "a@b\r\n";
    CHECK(run(server, r).outcome == Outcome::kDropped);
    r = request();
    r.to.clear();
    CHECK(run(server, r).outcome == Outcome::kDropped);
    CHECK(server.log.empty());
}

TEST_CASE("the dots at the start of a line are doubled", "[smtp]") {
    CHECK(dotStuffed("") == "");
    CHECK(dotStuffed(".") == "..");
    CHECK(dotStuffed("a\r\n.b\r\n..\r\nc.\r\n") == "a\r\n..b\r\n...\r\nc.\r\n");
}

TEST_CASE("the longest run covers every wait of the conversation", "[smtp]") {
    // The deadline that a command and its reply share is not checked, the fake has no clock.
    // Waits that differ, so that a wait that is counted wrong shows in the sum.
    const SmtpTimeouts t{.connect = std::chrono::seconds(1),
                         .reply = std::chrono::seconds(10),
                         .final_reply = std::chrono::seconds(100),
                         .quit = std::chrono::seconds(1000)};
    for (const bool implicit : {false, true}) {
        for (const size_t recipients : {size_t{1}, size_t{2}, size_t{5}}) {
            FakeServer server;
            happy(server, Script{.starttls = !implicit, .fail_command = "-", .fail_answer = ""},
                  recipients);
            SmtpRequest r = request(implicit);
            r.to.resize(recipients, "a@example.com");
            REQUIRE(SmtpSession(server, t).run(r).outcome == Outcome::kDelivered);
            // The greeting waits for the time that is left of its wait, a little less.
            const Duration longest = longestSmtpRun(recipients, implicit, t);
            CHECK(server.budget <= longest);
            CHECK(longest - server.budget < std::chrono::milliseconds(10));
        }
    }
}

}  // namespace
}  // namespace marmot::email
