#include "modules/analyzers/rule_module.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/options.h"
#include "core/subject.h"
#include "modules/analyzers/open_alerts.h"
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

/// Returns the alert type of the fake rule @p name.
constexpr AlertType typeOf(char name) {
    switch (name) {
        case 'a':
            return AlertType::kPortDown;
        case 'b':
            return AlertType::kWanDown;
        case 'c':
            return AlertType::kSpeedChanged;
        default:
            return AlertType::kErrorRate;
    }
}

/// A rule that logs its construction, configure(), tick(), stop() and destruction.
template <char kName, RuleFlag kRuleFlag = RuleFlag::kOn>
class FakeRule final : public Rule {
  public:
    static constexpr AlertType kType = typeOf(kName);
    static constexpr RuleFlag kFlag = kRuleFlag;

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

/// Two rules that are on by default around one that is off by default.
constexpr std::array kMixed = {ruleEntry<FakeRule<'a'>>(),
                               ruleEntry<FakeRule<'b', RuleFlag::kOff>>(),
                               ruleEntry<FakeRule<'c'>>()};

/// A rule without a flag.
constexpr std::array kUnflagged = {ruleEntry<FakeRule<'d', RuleFlag::kNone>>()};

/// A module over the fake rules.
class FakeModule final : public RuleModule {
  public:
    explicit FakeModule(std::span<const RuleEntry> table = kTable) : RuleModule(table) {}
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
    int resolved = 0;  ///< The number of alerts that were closed.
    Core core{
        clock, timers, Limits{.max_devices = 10},
        [this](const Alert&, AlertEvent event) { resolved += event == AlertEvent::kResolved; },
        test::countingIds()};
    Context context{.core = core, .timers = timers, .clock = clock, .config = ModuleConfig{}};
    FakeModule module;

    /// Creates a module over the table @p table.
    explicit Fixture(std::span<const RuleEntry> table = kTable) : module(table) {}

    /// Sets the options of the context, which start() reads.
    void setOptions(Options options) { context.config.options = std::move(options); }

    /// Tells whether an alert of @p type is open.
    bool open(AlertType type) const { return !openAlerts(core.alerts, type).empty(); }

    /// Opens an alert of @p type.
    void openAlert(AlertType type) {
        core.alerts.set(type, NetworkName{.name = "wan"}, "", true, "open");
    }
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
    CHECK(f.log == Log{"a new", "a configure", "b new", "b configure"});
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

TEST_CASE("a flag that is not set gives the default of the entry", "[rule_module]") {
    Fixture f(kMixed);
    REQUIRE(f.module.start(f.context).has_value());
    CHECK(f.log == Log{"a new", "a configure", "c new", "c configure"});
    f.log.clear();
    f.module.reload(ModuleConfig{.options = {{"wan_down_enabled", {"1"}}}});
    CHECK(f.log == Log{"a configure", "b new", "b configure", "c configure"});
    CHECK(f.module.status().message.empty());
}

TEST_CASE("a rule that starts disabled is not made and its open alerts close", "[rule_module]") {
    Fixture f;
    f.openAlert(AlertType::kPortDown);
    f.openAlert(AlertType::kWanDown);
    f.setOptions({{"port_down_enabled", {"0"}}});
    REQUIRE(f.module.start(f.context).has_value());
    CHECK(f.log == Log{"b new", "b configure"});
    CHECK_FALSE(f.open(AlertType::kPortDown));
    CHECK(f.open(AlertType::kWanDown));
    CHECK(f.core.alerts.alerts().find(1)->closure == Closure::kUntracked);
    CHECK(f.resolved == 1);
    f.module.reload(ModuleConfig{.options = {{"port_down_enabled", {"0"}}}});
    CHECK(f.resolved == 1);
}

TEST_CASE("a reload that disables a rule destroys it without stop and closes its alerts",
          "[rule_module]") {
    Fixture f;
    REQUIRE(f.module.start(f.context).has_value());
    f.openAlert(AlertType::kPortDown);
    f.log.clear();
    f.module.reload(ModuleConfig{.options = {{"port_down_enabled", {"0"}}}});
    CHECK(f.log == Log{"a delete", "b configure"});
    CHECK_FALSE(f.open(AlertType::kPortDown));
    f.log.clear();
    f.module.stop();
    CHECK(f.log == Log{"b stop", "b delete"});
}

TEST_CASE("a rule that is enabled again starts as after a start", "[rule_module]") {
    Fixture f;
    REQUIRE(f.module.start(f.context).has_value());
    f.module.reload(ModuleConfig{.options = {{"port_down_enabled", {"0"}}}});
    f.log.clear();
    f.module.reload(ModuleConfig{});
    CHECK(f.log == Log{"a new", "a configure", "b configure"});
}

TEST_CASE("the tick runs the rules in the order of the table around a disabled one",
          "[rule_module]") {
    Fixture f(kMixed);
    f.setOptions({{"wan_down_enabled", {"0"}}});
    REQUIRE(f.module.start(f.context).has_value());
    f.log.clear();
    f.timers.advance(minutes{1});
    CHECK(f.log == Log{"a tick", "c tick"});
}

TEST_CASE("an invalid flag is named in the status and gives the default", "[rule_module]") {
    Fixture f(kMixed);
    f.setOptions({{"port_down_enabled", {"maybe"}}, {"wan_down_enabled", {"maybe"}}});
    REQUIRE(f.module.start(f.context).has_value());
    CHECK(f.module.status().message == "ignored options: port_down_enabled, wan_down_enabled");
    CHECK(f.log == Log{"a new", "a configure", "c new", "c configure"});
}

TEST_CASE("a rule without a flag runs and reads no option", "[rule_module]") {
    Fixture f(kUnflagged);
    f.setOptions({{"error_rate_enabled", {"0"}}});
    REQUIRE(f.module.start(f.context).has_value());
    CHECK(f.log == Log{"d new", "d configure"});
    CHECK(f.module.status().message.empty());
    f.log.clear();
    f.module.reload(ModuleConfig{.options = {{"error_rate_enabled", {"0"}}}});
    CHECK(f.log == Log{"d configure"});
    f.module.stop();
    CHECK(f.log == Log{"d configure", "d stop", "d delete"});
}

}  // namespace
}  // namespace marmot
