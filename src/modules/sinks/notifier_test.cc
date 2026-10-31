#include "modules/sinks/notifier.h"

#include <sys/syslog.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_type.h"
#include "core/clock.h"
#include "modules/sinks/notification.h"
#include "openwrt/http_client.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"

namespace marmot {
namespace {

using std::chrono::minutes;
using std::chrono::seconds;

/// A request of the fake transport, which notes when it is cancelled.
class FakeRequest final : public HttpRequest {
  public:
    /// Notes in @p cancelled that the request is gone.
    explicit FakeRequest(std::shared_ptr<bool> cancelled) : cancelled_(std::move(cancelled)) {}

    FakeRequest(const FakeRequest&) = delete;
    FakeRequest& operator=(const FakeRequest&) = delete;
    ~FakeRequest() override { *cancelled_ = true; }

  private:
    std::shared_ptr<bool> cancelled_;  ///< Set when the request is destroyed.
};

/// A transport that records the requests and lets the test answer them.
class FakeTransport final : public HttpTransport {
  public:
    /// A request that was made.
    struct Call {
        std::string url;                  ///< Where to.
        std::string body;                 ///< What was sent.
        Callback callback;                ///< Receives the answer.
        std::shared_ptr<bool> cancelled;  ///< Whether the request was destroyed.
    };

    std::unique_ptr<HttpRequest> post(const std::string& url,
                                      const std::vector<HttpHeader>& /*headers*/, std::string body,
                                      Callback callback) override {
        auto cancelled = std::make_shared<bool>(false);
        calls.push_back(Call{.url = url,
                             .body = std::move(body),
                             .callback = std::move(callback),
                             .cancelled = cancelled});
        return std::make_unique<FakeRequest>(cancelled);
    }

    /// Answers the call @p index with @p result.
    void answer(size_t index, HttpResult result) {
        Callback callback = std::move(calls[index].callback);
        callback(std::move(result));
    }

    /// Answers the call @p index with a response.
    void respond(size_t index, int status, std::string retry_after = "", std::string body = "") {
        answer(index, HttpResponse{.status = status,
                                   .retry_after = std::move(retry_after),
                                   .body = std::move(body)});
    }

    std::vector<Call> calls;  ///< Every request so far.
};

/// A notifier with a fake transport, manual time and a log that the test reads.
struct Fixture {
    Fixture()
        : notifier(clock, timers, transport, [this](int priority, const std::string& line) {
              lines.emplace_back(priority, line);
          }) {}

    /// Sets one Discord channel.
    void discord(Severity min = Severity::kInfo, const std::string& url = "https://hook/1") {
        notifier.configure({ChannelConfig{.name = "chat",
                                          .type = ChannelType::kDiscord,
                                          .enabled = true,
                                          .min_severity = min,
                                          .detail_level = DetailLevel::kFull,
                                          .url = url}});
    }

    /// Returns the status of the first channel.
    ChannelStatus first() const { return notifier.status().front(); }

    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    FakeTransport transport;
    std::vector<std::pair<int, std::string>> lines;  ///< What the notifier logged.
    Notifier notifier;
};

/// Returns a notification of @p severity with a summary that tells it from others.
Notification message(Severity severity = Severity::kInfo, const std::string& summary = "s") {
    return Notification{.kind = NotificationKind::kFiring,
                        .title = "Title",
                        .summary = summary,
                        .severity = severity,
                        .peak = severity,
                        .type = "new_device",
                        .subject = "",
                        .subject_name = "",
                        .details = {},
                        .time = std::nullopt,
                        .router = "r"};
}

TEST_CASE("every alert is logged, with or without channels", "[notifier]") {
    Fixture f;
    f.notifier.send(message(Severity::kInfo, "a"));
    f.notifier.send(message(Severity::kWarning, "b"));
    f.notifier.send(message(Severity::kCritical, "boom"));
    REQUIRE(f.lines.size() == 3);
    CHECK(f.lines[0] == std::make_pair(LOG_INFO, std::string("firing new_device: a")));
    CHECK(f.lines[1].first == LOG_WARNING);
    CHECK(f.lines[2] == std::make_pair(LOG_CRIT, std::string("firing new_device: boom")));
}

TEST_CASE("a channel below the minimum severity still gets the log line", "[notifier]") {
    Fixture f;
    f.discord(Severity::kCritical);
    f.notifier.send(message(Severity::kInfo));
    CHECK(f.lines.size() == 1);
    CHECK(f.transport.calls.empty());
}

TEST_CASE("a test message is not logged", "[notifier]") {
    Fixture f;
    f.discord();
    CHECK(f.notifier.test("chat", message()) == TestStart::kStarted);
    CHECK(f.lines.empty());
    CHECK(f.transport.calls.size() == 1);
}

TEST_CASE("a Discord channel sends the messages that reach its minimum, one at a time",
          "[notifier]") {
    Fixture f;
    f.discord(Severity::kWarning);
    f.notifier.send(message(Severity::kInfo));
    CHECK(f.transport.calls.empty());

    f.notifier.send(message(Severity::kWarning, "one"));
    f.notifier.send(message(Severity::kCritical, "two"));
    REQUIRE(f.transport.calls.size() == 1);
    CHECK(f.transport.calls[0].url == "https://hook/1");
    CHECK(f.transport.calls[0].body.find("one") != std::string::npos);
    CHECK(f.first().queued == 2);

    f.transport.respond(0, 204);
    REQUIRE(f.transport.calls.size() == 2);
    CHECK(f.transport.calls[1].body.find("two") != std::string::npos);
    CHECK(f.first().sent == 1);
    CHECK(f.first().queued == 1);
    f.transport.respond(1, 204);
    CHECK(f.first().sent == 2);
    CHECK(f.first().queued == 0);
    CHECK(f.transport.calls.size() == 2);
}

TEST_CASE("a channel sends the payload of its type", "[notifier]") {
    Fixture f;
    const auto channel = [](const std::string& name, ChannelType type) {
        return ChannelConfig{.name = name,
                             .type = type,
                             .enabled = true,
                             .min_severity = Severity::kInfo,
                             .detail_level = DetailLevel::kFull,
                             .url = "https://hook/" + name};
    };
    f.notifier.configure(
        {channel("discord", ChannelType::kDiscord), channel("webhook", ChannelType::kWebhook),
         channel("slack", ChannelType::kSlack), channel("mattermost", ChannelType::kMattermost)});
    f.notifier.send(message(Severity::kInfo, "x-y"));
    REQUIRE(f.transport.calls.size() == 4);
    CHECK(f.transport.calls[0].body.find(R"("embeds")") != std::string::npos);
    CHECK(f.transport.calls[1].body.find(R"("schema":"marmot-alert/1")") != std::string::npos);
    CHECK(f.transport.calls[2].body.find(R"("text":"x-y")") != std::string::npos);
    CHECK(f.transport.calls[3].body.find(R"("text":"x\\-y")") != std::string::npos);
}

TEST_CASE("a minimal channel sends no addresses, and the level changes in place", "[notifier]") {
    Fixture f;
    ChannelConfig config{.name = "chat",
                         .type = ChannelType::kWebhook,
                         .enabled = true,
                         .min_severity = Severity::kInfo,
                         .detail_level = DetailLevel::kMinimal,
                         .url = "https://hook/1"};
    f.notifier.configure({config});
    Notification secret = message(Severity::kInfo, "New device 192.168.1.9");
    secret.details = {{"ip", "192.168.1.9"}};
    f.notifier.send(secret);
    REQUIRE(f.transport.calls.size() == 1);
    CHECK(f.transport.calls[0].body.find("192.168.1.9") == std::string::npos);
    CHECK(f.transport.calls[0].body.find("New device") == std::string::npos);
    // The syslog line keeps everything.
    CHECK(f.lines.back().second.find("192.168.1.9") != std::string::npos);
    // A test message is reduced as well.
    REQUIRE(f.notifier.test("chat", secret) == TestStart::kStarted);
    CHECK(f.transport.calls.back().body.find("192.168.1.9") == std::string::npos);

    f.transport.respond(0, 204);
    CHECK(f.first().sent == 1);

    config.detail_level = DetailLevel::kFull;
    f.notifier.configure({config});
    f.notifier.send(secret);
    REQUIRE(f.transport.calls.size() == 3);
    CHECK(f.transport.calls[2].body.find("192.168.1.9") != std::string::npos);
    CHECK(f.first().sent == 1);
}

TEST_CASE("a new detail level drops what was rendered with the old one", "[notifier]") {
    Fixture f;
    ChannelConfig config{.name = "chat",
                         .type = ChannelType::kWebhook,
                         .enabled = true,
                         .min_severity = Severity::kInfo,
                         .detail_level = DetailLevel::kFull,
                         .url = "https://hook/1"};
    f.notifier.configure({config});
    Notification secret = message(Severity::kInfo, "New device 192.168.1.9");
    secret.details = {{"ip", "192.168.1.9"}};
    f.notifier.send(secret);
    f.notifier.send(secret);
    REQUIRE(f.transport.calls.size() == 1);
    // The first one waits for its retry, the second one behind it.
    f.transport.respond(0, 503);
    REQUIRE(f.first().queued == 2);

    config.detail_level = DetailLevel::kMinimal;
    f.notifier.configure({config});
    CHECK(f.first().queued == 0);
    f.timers.advance(Notifier::kMaxBackoff);
    CHECK(f.transport.calls.size() == 1);

    // One on its way is cancelled as well.
    f.notifier.send(secret);
    REQUIRE(f.transport.calls.size() == 2);
    CHECK(f.transport.calls[1].body.find("192.168.1.9") == std::string::npos);
    config.detail_level = DetailLevel::kFull;
    f.notifier.configure({config});
    CHECK(*f.transport.calls[1].cancelled);
    CHECK(f.first().queued == 0);
}

TEST_CASE("discard drops what waits and what is on its way", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message(Severity::kInfo, "one"));
    f.notifier.send(message(Severity::kInfo, "two"));
    REQUIRE(f.transport.calls.size() == 1);
    f.notifier.discard();
    CHECK(*f.transport.calls[0].cancelled);
    CHECK(f.first().queued == 0);
    CHECK(f.first().dropped == 0);
}

TEST_CASE("a mute keeps the log and the tests and stops the channels", "[notifier]") {
    bool muted = true;
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    FakeTransport transport;
    int lines = 0;
    Notifier notifier(
        clock, timers, transport, [&](int, const std::string&) { ++lines; }, [&] { return muted; });
    notifier.configure({ChannelConfig{.name = "chat",
                                      .type = ChannelType::kDiscord,
                                      .enabled = true,
                                      .min_severity = Severity::kInfo,
                                      .detail_level = DetailLevel::kFull,
                                      .url = "https://hook/1"}});
    notifier.send(message(Severity::kCritical, "muted"));
    CHECK(lines == 1);
    CHECK(transport.calls.empty());
    CHECK(notifier.test("chat", message()) == TestStart::kStarted);
    CHECK(transport.calls.size() == 1);

    muted = false;
    notifier.send(message(Severity::kInfo, "after"));
    REQUIRE(transport.calls.size() == 2);
    CHECK(transport.calls[1].body.find("after") != std::string::npos);
}

TEST_CASE("the URL of a channel must be https, or http for a self-hosted type", "[notifier]") {
    CHECK(validChannelUrl(ChannelType::kDiscord, "https://discord.com/api/webhooks/1/x"));
    CHECK_FALSE(validChannelUrl(ChannelType::kDiscord, "http://discord.com/api/webhooks/1/x"));
    CHECK_FALSE(validChannelUrl(ChannelType::kDiscord, "https://"));
    CHECK(validChannelUrl(ChannelType::kWebhook, "http://192.168.1.10:8123/api/webhook/x"));
    CHECK_FALSE(validChannelUrl(ChannelType::kWebhook, "http://"));
    CHECK_FALSE(validChannelUrl(ChannelType::kWebhook, "ftp://host/x"));
    CHECK(validChannelUrl(ChannelType::kMattermost, "http://chat.lan/hooks/x"));
    CHECK_FALSE(validChannelUrl(ChannelType::kSlack, "http://hooks.slack.com/services/x"));
}

TEST_CASE("every message about an incident passes when its peak reaches the minimum",
          "[notifier]") {
    Fixture f;
    f.discord(Severity::kCritical);
    // The opening at info did not reach the minimum, the incident did not either.
    Notification opening = message(Severity::kInfo);
    f.notifier.send(opening);
    CHECK(f.transport.calls.empty());

    // The change to critical, the change back and the resolution all carry the peak.
    Notification changed = message(Severity::kCritical);
    changed.kind = NotificationKind::kChanged;
    f.notifier.send(changed);
    changed.severity = Severity::kWarning;
    f.notifier.send(changed);
    Notification resolved = message(Severity::kWarning);
    resolved.kind = NotificationKind::kResolved;
    resolved.peak = Severity::kCritical;
    f.notifier.send(resolved);
    CHECK(f.transport.calls.size() == 1);
    CHECK(f.first().sent + f.first().queued == 3);
    // The log priority follows the current severity.
    REQUIRE(f.lines.size() == 4);
    CHECK(f.lines[2].first == LOG_WARNING);
}

TEST_CASE("a resolution passes when its alert did", "[notifier]") {
    Fixture f;
    f.discord(Severity::kWarning);
    Notification resolved = message(Severity::kWarning);
    resolved.kind = NotificationKind::kResolved;
    f.notifier.send(resolved);
    CHECK(f.transport.calls.size() == 1);
}

TEST_CASE("a rate limit waits for the time that the server gives", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message());
    f.transport.respond(0, 429, "9", R"({"message":"slow down","retry_after":2.5,"global":false})");
    CHECK(f.first().queued == 1);
    CHECK(f.first().last_error.empty());
    f.timers.advance(seconds{2});
    CHECK(f.transport.calls.size() == 1);
    f.timers.advance(std::chrono::milliseconds{600});
    REQUIRE(f.transport.calls.size() == 2);
    CHECK(f.transport.calls[1].body == f.transport.calls[0].body);

    // Without a body the header counts.
    f.transport.respond(1, 429, "3");
    f.timers.advance(seconds{2});
    CHECK(f.transport.calls.size() == 2);
    f.timers.advance(seconds{2});
    CHECK(f.transport.calls.size() == 3);
    f.transport.respond(2, 204);
    CHECK(f.first().sent == 1);
}

TEST_CASE("a rate limit may wait up to an hour, more is cut", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message());
    f.transport.respond(0, 429, "", R"({"retry_after":3600})");
    f.timers.advance(seconds{3599});
    CHECK(f.transport.calls.size() == 1);
    f.timers.advance(seconds{1});
    REQUIRE(f.transport.calls.size() == 2);

    // Huge or odd values stay within the hour, the header counts without a body.
    f.transport.respond(1, 429, "1e9");
    f.timers.advance(Notifier::kMaxRateLimitWait - seconds{1});
    CHECK(f.transport.calls.size() == 2);
    f.timers.advance(seconds{1});
    REQUIRE(f.transport.calls.size() == 3);
    f.transport.respond(2, 429, "inf");
    f.timers.advance(Notifier::kMaxRateLimitWait);
    REQUIRE(f.transport.calls.size() == 4);

    // A rate limit leaves the backoff of the errors alone.
    f.transport.respond(3, 503);
    f.timers.advance(Notifier::kInitialBackoff);
    CHECK(f.transport.calls.size() == 5);
    CHECK(f.first().last_error == "HTTP 503");
}

/// Fails the call @p call with a 503 and checks that the next try comes after @p wait.
void failAndWait(Fixture& f, size_t call, Duration wait) {
    REQUIRE(f.transport.calls.size() == call + 1);
    f.transport.respond(call, 503);
    CHECK(f.first().last_error == "HTTP 503");
    CHECK(f.first().last_error_time.has_value());
    f.timers.advance(wait - seconds{1});
    CHECK(f.transport.calls.size() == call + 1);
    f.timers.advance(seconds{1});
}

TEST_CASE("a server error is tried again after 30 seconds, doubled up to 15 minutes",
          "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message());
    Duration wait = Notifier::kInitialBackoff;
    for (size_t call = 0; call < 8; ++call) {
        failAndWait(f, call, wait);
        wait = std::min(wait * 2, Notifier::kMaxBackoff);
    }
    CHECK(wait == Notifier::kMaxBackoff);
    // A success starts the waits anew.
    f.transport.respond(8, 204);
    f.notifier.send(message());
    f.transport.respond(9, 500);
    f.timers.advance(Notifier::kInitialBackoff);
    CHECK(f.transport.calls.size() == 11);
}

TEST_CASE("a network error is tried again and recorded without the URL", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message());
    f.transport.answer(0, std::unexpected("cannot connect"));
    CHECK(f.first().last_error == "cannot connect");
    CHECK(f.first().queued == 1);
    f.timers.advance(Notifier::kInitialBackoff);
    CHECK(f.transport.calls.size() == 2);
}

TEST_CASE("any other answer drops the message and goes on", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message(Severity::kInfo, "first"));
    f.notifier.send(message(Severity::kInfo, "second"));
    f.transport.respond(0, 404);
    CHECK(f.first().dropped == 1);
    CHECK(f.first().last_error.find("404") != std::string::npos);
    // No wait: the next message goes at once.
    REQUIRE(f.transport.calls.size() == 2);
    CHECK(f.transport.calls[1].body.find("second") != std::string::npos);
}

TEST_CASE("a full queue drops its oldest message", "[notifier]") {
    Fixture f;
    f.discord();
    for (size_t i = 0; i < Notifier::kMaxQueue + 5; ++i) {
        f.notifier.send(message(Severity::kInfo, "m" + std::to_string(i)));
    }
    CHECK(f.first().queued == Notifier::kMaxQueue);
    CHECK(f.first().dropped == 5);
    // The request in flight was never cancelled, and none was made for a new message.
    REQUIRE(f.transport.calls.size() == 1);
    CHECK_FALSE(*f.transport.calls[0].cancelled);
    // The messages that were dropped are the oldest ones that waited, not the one in flight.
    f.transport.respond(0, 204);
    REQUIRE(f.transport.calls.size() == 2);
    CHECK(f.transport.calls[1].body.find(R"("description":"m6")") != std::string::npos);
}

TEST_CASE("a full queue while the channel waits drops the first message", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message(Severity::kInfo, "first"));
    f.transport.respond(0, 503);
    for (size_t i = 0; i < Notifier::kMaxQueue; ++i) {
        f.notifier.send(message(Severity::kInfo, "n" + std::to_string(i)));
    }
    CHECK(f.first().queued == Notifier::kMaxQueue);
    CHECK(f.first().dropped == 1);
    f.timers.advance(Notifier::kInitialBackoff);
    REQUIRE(f.transport.calls.size() == 2);
    CHECK(f.transport.calls[1].body.find(R"("description":"n0")") != std::string::npos);
}

TEST_CASE("a success resets the wait after failures", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message());
    f.transport.respond(0, 503);
    f.timers.advance(Notifier::kInitialBackoff);
    f.transport.respond(1, 503);
    f.timers.advance(2 * Notifier::kInitialBackoff);
    f.transport.respond(2, 204);
    f.notifier.send(message());
    f.transport.respond(3, 503);
    f.timers.advance(Notifier::kInitialBackoff);
    CHECK(f.transport.calls.size() == 5);
}

/// Returns a test notification.
Notification testMessage() {
    Notification test = message(Severity::kInfo, "test");
    test.kind = NotificationKind::kTest;
    return test;
}

TEST_CASE("a test message goes to one channel whatever its minimum", "[notifier]") {
    Fixture f;
    f.discord(Severity::kCritical);
    CHECK(f.notifier.test("other", testMessage()) == TestStart::kNoChannel);
    CHECK(f.notifier.test("chat", testMessage()) == TestStart::kStarted);
    CHECK(f.transport.calls.size() == 1);

    f.notifier.configure({ChannelConfig{.name = "chat",
                                        .type = ChannelType::kDiscord,
                                        .enabled = false,
                                        .min_severity = Severity::kInfo,
                                        .detail_level = DetailLevel::kFull,
                                        .url = "https://hook/1"}});
    CHECK(f.notifier.test("chat", testMessage()) == TestStart::kNoChannel);
}

TEST_CASE("a test is sent at once, apart from the queue and the backoff", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message());
    f.transport.respond(0, 503);
    f.notifier.send(message());
    REQUIRE(f.first().queued == 2);
    CHECK(f.first().test_state == TestState::kNone);

    CHECK(f.notifier.test("chat", testMessage()) == TestStart::kStarted);
    REQUIRE(f.transport.calls.size() == 2);
    CHECK(f.first().test_state == TestState::kSending);
    f.transport.respond(1, 204);

    const ChannelStatus status = f.first();
    CHECK(status.test_state == TestState::kSent);
    CHECK(status.test_error.empty());
    // The alerts are untouched: still queued behind the backoff, nothing counted for the test.
    CHECK(status.queued == 2);
    CHECK(status.sent == 0);
    CHECK_FALSE(status.last_success.has_value());
    CHECK(status.last_error == "HTTP 503");
    f.timers.advance(Notifier::kInitialBackoff);
    CHECK(f.transport.calls.size() == 3);
}

TEST_CASE("a failed test says why, is not tried again and leaves the alerts alone", "[notifier]") {
    Fixture f;
    f.discord();
    SECTION("a client error") {
        f.notifier.test("chat", testMessage());
        f.transport.respond(0, 404);
        CHECK(f.first().test_error == "HTTP 404");
    }
    SECTION("a rate limit") {
        f.notifier.test("chat", testMessage());
        f.transport.respond(0, 429, "5");
        CHECK(f.first().test_error == "HTTP 429, rate limited");
    }
    SECTION("a transport error") {
        f.notifier.test("chat", testMessage());
        f.transport.answer(0, std::unexpected(std::string("cannot connect")));
        CHECK(f.first().test_error == "cannot connect");
    }
    CHECK(f.first().test_state == TestState::kFailed);
    CHECK(f.first().last_error.empty());
    CHECK_FALSE(f.first().last_error_time.has_value());
    CHECK(f.first().dropped == 0);
    f.timers.advance(Notifier::kMaxRateLimitWait);
    CHECK(f.transport.calls.size() == 1);

    // A new test may follow, and clears the error.
    CHECK(f.notifier.test("chat", testMessage()) == TestStart::kStarted);
    CHECK(f.first().test_state == TestState::kSending);
    CHECK(f.first().test_error.empty());
}

TEST_CASE("a second test is refused while the first one is sending", "[notifier]") {
    Fixture f;
    f.discord();
    CHECK(f.notifier.test("chat", testMessage()) == TestStart::kStarted);
    CHECK(f.notifier.test("chat", testMessage()) == TestStart::kBusy);
    CHECK(f.transport.calls.size() == 1);
    f.transport.respond(0, 204);
    CHECK(f.notifier.test("chat", testMessage()) == TestStart::kStarted);
}

TEST_CASE("disabling a channel cancels its test, a reconfiguration keeps it", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.test("chat", testMessage());
    f.discord(Severity::kCritical);
    CHECK(f.first().test_state == TestState::kSending);
    CHECK_FALSE(*f.transport.calls[0].cancelled);

    f.notifier.configure({ChannelConfig{.name = "chat",
                                        .type = ChannelType::kDiscord,
                                        .enabled = false,
                                        .min_severity = Severity::kInfo,
                                        .detail_level = DetailLevel::kFull,
                                        .url = "https://hook/1"}});
    CHECK(*f.transport.calls[0].cancelled);
    CHECK(f.first().test_state == TestState::kNone);

    // A channel that starts anew has no test.
    f.discord();
    f.notifier.test("chat", testMessage());
    f.discord(Severity::kInfo, "https://hook/2");
    CHECK(f.first().test_state == TestState::kNone);
}

TEST_CASE("a new configuration keeps a channel that did not change", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message());
    f.notifier.send(message());
    f.transport.respond(0, 204);
    REQUIRE(f.transport.calls.size() == 2);

    f.discord(Severity::kCritical);
    CHECK(f.first().sent == 1);
    CHECK(f.first().queued == 1);
    CHECK(f.first().min_severity == Severity::kCritical);
    CHECK_FALSE(*f.transport.calls[1].cancelled);

    // Another URL is another channel: the request is cancelled and the health starts anew.
    f.discord(Severity::kCritical, "https://hook/2");
    CHECK(*f.transport.calls[1].cancelled);
    CHECK(f.first().sent == 0);
    CHECK(f.first().queued == 0);
    CHECK(f.first().credential_set);
}

TEST_CASE("a new URL starts a fresh channel and cancels the old request", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message());
    REQUIRE(f.transport.calls.size() == 1);
    f.discord(Severity::kInfo, "https://hook/other");
    CHECK(*f.transport.calls[0].cancelled);
    CHECK(f.first().queued == 0);
    CHECK(f.first().sent == 0);
    f.notifier.send(message());
    REQUIRE(f.transport.calls.size() == 2);
    CHECK(f.transport.calls[1].url == "https://hook/other");
}

TEST_CASE("a removed or disabled channel cancels its request", "[notifier]") {
    Fixture f;
    f.discord();
    f.notifier.send(message());
    REQUIRE(f.transport.calls.size() == 1);
    f.notifier.configure({ChannelConfig{.name = "chat",
                                        .type = ChannelType::kDiscord,
                                        .enabled = false,
                                        .min_severity = Severity::kInfo,
                                        .detail_level = DetailLevel::kFull,
                                        .url = "https://hook/1"}});
    CHECK(*f.transport.calls[0].cancelled);
    CHECK(f.first().queued == 0);
    f.notifier.send(message());
    CHECK(f.transport.calls.size() == 1);

    f.discord();
    f.notifier.send(message());
    REQUIRE(f.transport.calls.size() == 2);
    f.notifier.configure({});
    CHECK(*f.transport.calls[1].cancelled);
    CHECK(f.notifier.status().empty());
}

TEST_CASE("the channel types have names", "[notifier]") {
    CHECK(channelTypeFromName("discord") == ChannelType::kDiscord);
    CHECK_FALSE(channelTypeFromName("syslog").has_value());
    CHECK_FALSE(channelTypeFromName("mail").has_value());
    for (const ChannelType type : {ChannelType::kDiscord, ChannelType::kWebhook,
                                   ChannelType::kSlack, ChannelType::kMattermost}) {
        CHECK(channelTypeFromName(channelTypeName(type)) == type);
    }
    CHECK(channelTypeName(ChannelType::kMattermost) == "mattermost");
}

}  // namespace
}  // namespace marmot
