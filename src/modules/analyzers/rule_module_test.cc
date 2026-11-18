#include "modules/analyzers/rule_module.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/rule.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"

namespace marmot {
namespace {

using std::chrono::minutes;

/// What the fake rules did, as "name event".
using Log = std::vector<std::string>;

/// The log that the fake rules write to.
Log* g_log = nullptr;

/// A rule that logs its construction, configure(), tick(), stop() and destruction.
template <char kName>
class FakeRule final : public Rule {
  public:
    static constexpr AlertType kType = kName == 'a' ? AlertType::kPortDown : AlertType::kWanDown;

    /// Logs the construction.
    FakeRule(Context& context, ModuleStatus& status) : Rule(context, status) { log("new"); }
    FakeRule(const FakeRule&) = delete;
    FakeRule& operator=(const FakeRule&) = delete;
    FakeRule(FakeRule&&) = delete;
    FakeRule& operator=(FakeRule&&) = delete;
    ~FakeRule() override { log("delete"); }

    void configure(OptionReader& /*options*/, const ModuleConfig& /*config*/) override {
        log("configure");
    }
    void tick() override { log("tick"); }
    void stop() override { log("stop"); }

  private:
    /// Adds "<name> <event>" to the log.
    static void log(std::string_view event) {
        g_log->push_back(std::string{kName} + " " + std::string{event});
    }
};

constexpr std::array kTable = {ruleEntry<FakeRule<'a'>>(), ruleEntry<FakeRule<'b'>>()};

/// A module over the fake rules.
class FakeModule final : public RuleModule {
  public:
    FakeModule() : RuleModule(kTable) {}
    std::string_view name() const override { return "fake"; }
};

/// Points g_log at a log while it lives.
struct LogScope {
    explicit LogScope(Log& log) { g_log = &log; }
    ~LogScope() { g_log = nullptr; }
    LogScope(const LogScope&) = delete;
    LogScope& operator=(const LogScope&) = delete;
    LogScope(LogScope&&) = delete;
    LogScope& operator=(LogScope&&) = delete;
};

/// A module over the fake rules, with what it needs to run. The module is destroyed before the
/// scope, so the rules of a running module can still log.
struct Fixture {
    Log log;  ///< What the fake rules did.
    LogScope scope{log};
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core{clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()};
    Context context{.core = core, .timers = timers, .clock = clock, .config = ModuleConfig{}};
    FakeModule module;
};

TEST_CASE("the alert types come from the table before the first start", "[rule_module]") {
    Fixture f;
    CHECK(f.module.alertTypes() ==
          std::vector<AlertType>{AlertType::kPortDown, AlertType::kWanDown});
    CHECK(f.log.empty());
}

TEST_CASE("stop calls the stop of every rule before any rule is destroyed", "[rule_module]") {
    Fixture f;
    REQUIRE(f.module.start(f.context).has_value());
    f.log.clear();
    f.module.stop();
    // The standard leaves open in which order a vector destroys its elements.
    REQUIRE(f.log.size() == 4);
    std::ranges::sort(f.log.begin() + 2, f.log.end());
    CHECK(f.log == Log{"a stop", "b stop", "a delete", "b delete"});
    CHECK(f.module.status().state == ModuleState::kStopped);
}

TEST_CASE("destroying a started module destroys its rules without stop", "[rule_module]") {
    Fixture f;
    {
        FakeModule module;
        REQUIRE(module.start(f.context).has_value());
        f.log.clear();
    }
    std::ranges::sort(f.log);
    CHECK(f.log == Log{"a delete", "b delete"});
}

TEST_CASE("a restart makes new rules that tick once a minute", "[rule_module]") {
    Fixture f;
    const std::size_t others = f.timers.armed();
    REQUIRE(f.module.start(f.context).has_value());
    f.module.stop();
    CHECK(f.timers.armed() == others);
    f.log.clear();
    REQUIRE(f.module.start(f.context).has_value());
    CHECK(f.log == Log{"a new", "b new", "a configure", "b configure"});
    CHECK(f.timers.armed() == others + 1);
    f.log.clear();
    f.timers.advance(minutes{1});
    CHECK(f.log == Log{"a tick", "b tick"});
    CHECK(f.timers.armed() == others + 1);
}

TEST_CASE("a reload configures the existing rules and does nothing while stopped",
          "[rule_module]") {
    Fixture f;
    f.module.reload(f.context.config);
    CHECK(f.log.empty());
    REQUIRE(f.module.start(f.context).has_value());
    f.log.clear();
    f.module.reload(f.context.config);
    CHECK(f.log == Log{"a configure", "b configure"});
    f.module.stop();
    f.log.clear();
    f.module.reload(f.context.config);
    CHECK(f.log.empty());
}

}  // namespace
}  // namespace marmot
