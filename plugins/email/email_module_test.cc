#include "email/email_module.h"

#include <expected>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/module.h"
#include "modules/sinks/notifier.h"
#include "openwrt/http_client.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"

namespace marmot::email {
namespace {

/// A Notifier with the fakes that it needs, and a Context that has it.
struct Env {
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core{clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()};
    HttpClient http;
    Notifier notifier{clock, timers, http, [](int, const std::string&) {}};
    Context context{.core = core,
                    .timers = timers,
                    .clock = clock,
                    .config = ModuleConfig{},
                    .notifier = &notifier};
};

/// Returns the configuration of an e-mail channel.
ChannelConfig mail() {
    return ChannelConfig{.name = "mail",
                         .type = "email",
                         .enabled = true,
                         .min_severity = Severity::kInfo,
                         .detail_level = DetailLevel::kFull,
                         .options = {{"server", {"smtp.example.com"}},
                                     {"username", {"u@example.com"}},
                                     {"password", {"pw"}},
                                     {"from", {"u@example.com"}},
                                     {"to", {"a@example.com"}}}};
}

TEST_CASE("the module is called email and raises no alerts", "[email-module]") {
    EmailModule module;
    CHECK(module.name() == "email");
    CHECK(module.alertTypes().empty());
    CHECK(module.status().state == ModuleState::kStopped);
}

TEST_CASE("starting adds the type and stopping removes it with its channels", "[email-module]") {
    Env env;
    EmailModule module;
    CHECK(env.notifier.configure({mail()}).size() == 1);

    REQUIRE(module.start(env.context).has_value());
    CHECK(module.status().state == ModuleState::kRunning);
    CHECK(env.notifier.configure({mail()}).empty());
    REQUIRE(env.notifier.status().size() == 1);
    CHECK(env.notifier.status().front().type == "email");
    module.reload(ModuleConfig{});
    CHECK(module.status().state == ModuleState::kRunning);

    module.stop();
    CHECK(module.status().state == ModuleState::kStopped);
    CHECK(env.notifier.status().empty());
    CHECK(env.notifier.configure({mail()}).size() == 1);
    // A module that is stopped can stop again, and start again.
    module.stop();
    REQUIRE(module.start(env.context).has_value());
    CHECK(env.notifier.configure({mail()}).empty());
    module.stop();
}

TEST_CASE("the module does not start without a notifier", "[email-module]") {
    Env env;
    env.context.notifier = nullptr;
    EmailModule module;
    const auto started = module.start(env.context);
    REQUIRE_FALSE(started.has_value());
    CHECK(started.error() == "there is no notifier to add the channel type to");
    CHECK(module.status().state == ModuleState::kStopped);
    module.stop();
}

TEST_CASE("the module does not start if the type exists already", "[email-module]") {
    Env env;
    EmailModule first;
    EmailModule second;
    REQUIRE(first.start(env.context).has_value());
    const auto started = second.start(env.context);
    REQUIRE_FALSE(started.has_value());
    CHECK(started.error() == "a channel type called email exists already");
    CHECK(second.status().state == ModuleState::kStopped);
    // Stopping the one that failed leaves the type of the other alone.
    second.stop();
    CHECK(env.notifier.configure({mail()}).empty());
    first.stop();
}

}  // namespace
}  // namespace marmot::email
