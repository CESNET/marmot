#include <chrono>
#include <memory>
#include <optional>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_type.h"
#include "core/clock.h"
#include "modules/sinks/notification.h"
#include "modules/sinks/notifier.h"
#include "openwrt/http_client.h"
#include "openwrt/uloop.h"
#include "tests/support/http_test_server.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;
using test::ScriptedReply;

/// The Notifier with the real client and timers, against the scripted server.
struct Env {
    /// Starts everything, or fails the test.
    Env()
        : loop(Uloop::create().value()),
          server(test::HttpTestServer::start().value()),
          client(seconds{2}),
          notifier(clock, timers, client, [](int, const std::string&) {}) {
        notifier.configure({ChannelConfig{.name = "chat",
                                          .type = ChannelType::kDiscord,
                                          .enabled = true,
                                          .min_severity = Severity::kInfo,
                                          .url = server->url("/webhook/secret-token")}});
    }

    ~Env() {
        // Lets the deferred frees of the finished requests run.
        Uloop::runOnce(milliseconds{20});
    }

    Env(const Env&) = delete;
    Env& operator=(const Env&) = delete;

    /// Runs the loop until @p done says so, for at most five seconds.
    template <typename Done>
    void runUntil(Done done) {
        const auto end = std::chrono::steady_clock::now() + seconds{5};
        while (!done() && std::chrono::steady_clock::now() < end) {
            Uloop::runOnce(milliseconds{5});
        }
    }

    std::unique_ptr<Uloop> loop;                   ///< Lives longest.
    std::unique_ptr<test::HttpTestServer> server;  ///< Answers the requests.
    SystemClock clock;                             ///< Real time.
    UloopTimerFactory timers;                      ///< Real timers.
    HttpClient client;                             ///< Sends the requests.
    Notifier notifier;                             ///< Under test.
};

/// Returns a notification to send.
Notification message() {
    return Notification{.kind = NotificationKind::kFiring,
                        .title = "New device",
                        .summary = "New device 192.168.1.23",
                        .severity = Severity::kInfo,
                        .type = "new_device",
                        .subject = "",
                        .details = {{"ip", "192.168.1.23"}},
                        .time = std::nullopt,
                        .router = "router1"};
}

TEST_CASE("a rate limit is waited out and the message goes through", "[notifier-http]") {
    Env env;
    env.server->script(
        {ScriptedReply{.status = 429,
                       .headers = {},
                       .body = R"({"message":"You are being rate limited.","retry_after":0.2})",
                       .silent = false},
         ScriptedReply{.status = 204, .headers = {}, .body = "", .silent = false}});
    env.notifier.send(message());
    env.runUntil([&] { return env.notifier.status().front().sent == 1; });

    const ChannelStatus status = env.notifier.status().front();
    CHECK(status.sent == 1);
    CHECK(status.queued == 0);
    CHECK(status.last_error.empty());
    REQUIRE(env.server->requests().size() == 2);
    CHECK(env.server->requests()[0].path == "/webhook/secret-token");
    CHECK(env.server->requests()[0].body == env.server->requests()[1].body);
    CHECK(env.server->requests()[0].body.find(R"("username":"Marmot")") != std::string::npos);
}

TEST_CASE("a 404 drops the message and is not tried again", "[notifier-http]") {
    Env env;
    env.server->script({ScriptedReply{.status = 404, .headers = {}, .body = "", .silent = false}});
    env.notifier.send(message());
    env.runUntil([&] { return env.notifier.status().front().dropped == 1; });

    const ChannelStatus status = env.notifier.status().front();
    CHECK(status.dropped == 1);
    CHECK(status.sent == 0);
    CHECK(status.last_error.find("404") != std::string::npos);
    CHECK(status.last_error.find("secret-token") == std::string::npos);
    // Nothing else comes.
    const auto end = std::chrono::steady_clock::now() + milliseconds{300};
    while (std::chrono::steady_clock::now() < end) {
        Uloop::runOnce(milliseconds{5});
    }
    CHECK(env.server->requests().size() == 1);
}

}  // namespace
}  // namespace marmot
