#include "daemon/module_manager.h"

#include <expected>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/core.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/module.h"
#include "daemon/config.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

/// A module that records what the manager does to it.
class RecordingModule final : public Module {
  public:
    /// Creates a module called @p name that raises @p types.
    RecordingModule(std::string name, std::vector<AlertType> types)
        : name_(std::move(name)), types_(std::move(types)) {}

    std::string_view name() const override { return name_; }

    std::expected<void, std::string> start(Context& context) override {
        ++starts;
        config = context.config;
        if (fail_start) {
            return std::unexpected("cannot start");
        }
        running = true;
        return {};
    }

    void reload(const ModuleConfig& new_config) override {
        ++reloads;
        config = new_config;
    }

    void stop() override {
        ++stops;
        running = false;
    }

    ModuleStatus status() const override {
        return ModuleStatus{
            .failed = failed, .last_data = std::nullopt, .message = "", .counters = {{"seen", 7}}};
    }

    std::vector<AlertType> alertTypes() const override { return types_; }

    std::vector<std::string> sectionTypes() const override { return section_types; }

    std::vector<Input> inputs() const override { return provided; }

    std::vector<Input> provided;  ///< What inputs() returns.

    std::vector<std::string> section_types;  ///< What sectionTypes() returns.
    int starts = 0;                          ///< Calls of start().
    int reloads = 0;                         ///< Calls of reload().
    int stops = 0;                           ///< Calls of stop().
    bool running = false;                    ///< Between a successful start() and stop().
    bool fail_start = false;                 ///< Makes start() fail.
    bool failed = false;                     ///< What status() reports as failed.
    ModuleConfig config;                     ///< The settings of the last start() or reload().

  private:
    std::string name_;              ///< The module name.
    std::vector<AlertType> types_;  ///< What alertTypes() returns.
};

/// A manager with two modules, which the test keeps pointers to.
struct Fixture {
    Fixture() {
        auto first =
            std::make_unique<RecordingModule>("alpha", std::vector<AlertType>{AlertType::kScan});
        auto second = std::make_unique<RecordingModule>(
            "beta", std::vector<AlertType>{AlertType::kPortDown, AlertType::kScan});
        alpha = first.get();
        beta = second.get();
        manager.add(std::move(first));
        manager.add(std::move(second));
    }

    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core{clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()};
    ModuleManager manager{core, timers, clock};
    RecordingModule* alpha = nullptr;  ///< Owned by the manager.
    RecordingModule* beta = nullptr;   ///< Owned by the manager.
};

/// Returns a configuration with the `module` sections @p modules.
Config configWith(std::vector<ModuleSetting> modules) {
    Config config;
    config.modules = std::move(modules);
    return config;
}

/// Returns a setting for the module @p name.
ModuleSetting setting(const std::string& name, bool enabled) {
    return ModuleSetting{.name = name, .enabled = enabled, .options = {}};
}

TEST_CASE("modules without a section start with their defaults", "[modules]") {
    Fixture f;
    f.manager.apply({});
    CHECK(f.alpha->running);
    CHECK(f.beta->running);
    CHECK(f.alpha->config.options.empty());
}

TEST_CASE("the default hold reaches the modules at the start and at a reload", "[modules]") {
    Fixture f;
    f.manager.apply({});
    CHECK(f.alpha->config.default_hold == std::chrono::minutes{15});
    Config config;
    config.hold = std::chrono::minutes{40};
    f.manager.apply(config);
    CHECK(f.alpha->reloads == 1);
    CHECK(f.alpha->config.default_hold == std::chrono::minutes{40});
}

TEST_CASE("the WAN interface reaches the modules at the start and at a reload", "[modules]") {
    Fixture f;
    f.manager.apply({});
    CHECK(f.alpha->config.wan_interface == "wan");
    Config config;
    config.wan_interface = "wan2";
    f.manager.apply(config);
    CHECK(f.alpha->config.wan_interface == "wan2");
}

TEST_CASE("the UCI directory reaches the modules", "[modules]") {
    Fixture f;
    f.manager.apply({});
    CHECK(f.alpha->config.confdir == "/etc/config");
    f.manager.apply({}, "/tmp/conf");
    CHECK(f.alpha->config.confdir == "/tmp/conf");
}

/// Returns a configuration with a section of each type in @p types, named after the type.
Config configWithSections(const std::vector<std::string>& types) {
    Config config;
    for (const std::string& type : types) {
        config.sections[type].push_back(ConfigSection{.name = type + "1", .options = {}});
    }
    return config;
}

TEST_CASE("a module gets only the sections of the types that it claims", "[modules]") {
    Fixture f;
    f.alpha->section_types = {"target"};
    Config config = configWithSections({"target", "other"});
    config.sections["target"].push_back(ConfigSection{.name = "second", .options = {{"a", {"1"}}}});
    f.manager.apply(config);
    REQUIRE(f.alpha->config.sections.size() == 1);
    const auto& targets = f.alpha->config.sections["target"];
    REQUIRE(targets.size() == 2);
    CHECK(targets[0].name == "target1");
    CHECK(targets[1].name == "second");
    CHECK(targets[1].options == Options{{"a", {"1"}}});
    CHECK(f.beta->config.sections.empty());

    f.manager.apply(configWithSections({"other"}));
    CHECK(f.alpha->reloads == 1);
    CHECK(f.alpha->config.sections.empty());
    f.manager.apply(configWithSections({"target"}));
    CHECK(f.alpha->config.sections["target"].size() == 1);
}

TEST_CASE("the claimed section types are those of every module, enabled or not", "[modules]") {
    Fixture f;
    CHECK(f.manager.sectionTypes().empty());
    f.alpha->section_types = {"target"};
    f.beta->section_types = {"target", "rule"};
    CHECK(f.manager.sectionTypes() == std::set<std::string>{"target", "rule"});
    f.manager.apply(configWith({setting("beta", false)}));
    CHECK(f.manager.sectionTypes() == std::set<std::string>{"target", "rule"});
}

TEST_CASE("a section disables a module and hands its options to the others", "[modules]") {
    Fixture f;
    ModuleSetting alpha = setting("alpha", true);
    alpha.options["interval"] = {"30"};
    f.manager.apply(configWith({alpha, setting("beta", false)}));
    CHECK(f.alpha->running);
    CHECK_FALSE(f.beta->running);
    CHECK(f.beta->starts == 0);
    CHECK(f.alpha->config.options.size() == 1);
}

TEST_CASE("a reload applies new options and starts and stops modules", "[modules]") {
    Fixture f;
    f.manager.apply(configWith({setting("beta", false)}));
    ModuleSetting alpha = setting("alpha", true);
    alpha.options["interval"] = {"60"};
    f.manager.apply(configWith({alpha, setting("beta", true)}));
    CHECK(f.alpha->reloads == 1);
    CHECK(f.alpha->starts == 1);
    CHECK(f.alpha->config.options.size() == 1);
    CHECK(f.beta->running);
    CHECK(f.beta->starts == 1);

    f.manager.apply(configWith({setting("alpha", false)}));
    CHECK_FALSE(f.alpha->running);
    CHECK(f.alpha->stops == 1);
    CHECK(f.beta->reloads == 1);
}

TEST_CASE("a module that was switched off starts again when it is switched on", "[modules]") {
    Fixture f;
    f.manager.apply({});
    f.manager.apply(configWith({setting("alpha", false)}));
    f.manager.apply({});
    CHECK(f.alpha->running);
    CHECK(f.alpha->starts == 2);
    CHECK(f.alpha->stops == 1);
}

TEST_CASE("a module that fails to start is reported and tried again at the next apply",
          "[modules]") {
    Fixture f;
    f.alpha->fail_start = true;
    f.manager.apply({});
    const ManagerStatus failed = f.manager.status();
    REQUIRE(failed.modules.size() == 2);
    CHECK(failed.modules[0].state == ModuleState::kError);
    CHECK(failed.modules[0].status.message == "cannot start");
    CHECK(failed.modules[1].state == ModuleState::kRunning);

    f.alpha->fail_start = false;
    f.manager.apply({});
    CHECK(f.alpha->running);
    CHECK(f.manager.status().modules[0].state == ModuleState::kRunning);
}

TEST_CASE("a module that is disabled after a failed start has no start error", "[modules]") {
    Fixture f;
    f.alpha->fail_start = true;
    f.manager.apply({});
    f.manager.apply(configWith({setting("alpha", false)}));
    const ModuleReport info = f.manager.status().modules[0];
    CHECK(info.state == ModuleState::kStopped);
    CHECK(info.status.message.empty());
}

TEST_CASE("the state of a module is decided by the manager", "[modules]") {
    Fixture f;
    CHECK(f.manager.status().modules[0].state == ModuleState::kStopped);

    f.manager.apply({});
    CHECK(f.manager.status().modules[0].state == ModuleState::kRunning);

    f.alpha->failed = true;
    const ManagerStatus failed = f.manager.status();
    CHECK(failed.modules[0].state == ModuleState::kError);
    CHECK(failed.modules[1].state == ModuleState::kRunning);

    f.manager.apply(configWith({setting("alpha", false)}));
    CHECK(f.manager.status().modules[0].state == ModuleState::kStopped);
}

TEST_CASE("stop stops the running modules", "[modules]") {
    Fixture f;
    f.manager.apply(configWith({setting("beta", false)}));
    f.manager.stop();
    CHECK_FALSE(f.alpha->running);
    CHECK(f.alpha->stops == 1);
    CHECK(f.beta->stops == 0);
}

TEST_CASE("the status lists the modules with what they report", "[modules]") {
    Fixture f;
    f.manager.apply(configWith({setting("beta", false)}));
    const ManagerStatus status = f.manager.status();
    REQUIRE(status.modules.size() == 2);
    CHECK(status.modules[0].name == "alpha");
    CHECK(status.modules[0].enabled);
    CHECK(status.modules[0].status.counters.size() == 1);
    CHECK(status.modules[1].name == "beta");
    CHECK_FALSE(status.modules[1].enabled);
    CHECK(status.errors.empty());
}

TEST_CASE("running finds a module only while it runs", "[modules]") {
    Fixture f;
    CHECK(f.manager.running("alpha") == nullptr);
    f.manager.apply(configWith({setting("beta", false)}));
    CHECK(f.manager.running("alpha") == f.alpha);
    CHECK(f.manager.running("beta") == nullptr);
    CHECK(f.manager.running("gamma") == nullptr);
    f.manager.stop();
    CHECK(f.manager.running("alpha") == nullptr);
}

TEST_CASE("runningModules lists the modules that run", "[modules]") {
    Fixture f;
    CHECK(f.manager.runningModules().empty());
    f.manager.apply(configWith({setting("beta", false)}));
    CHECK(f.manager.runningModules() == std::vector<const Module*>{f.alpha});
}

TEST_CASE("the alert types are those of the modules that are enabled", "[modules]") {
    Fixture f;
    CHECK(f.manager.alertTypes({}) == std::set<AlertType>{AlertType::kScan, AlertType::kPortDown});
    CHECK(f.manager.alertTypes({setting("beta", false)}) == std::set<AlertType>{AlertType::kScan});
    CHECK(f.manager.alertTypes({setting("alpha", false), setting("beta", false)}).empty());
}

TEST_CASE("the inputs are those of the modules that are enabled or that run", "[modules]") {
    Fixture f;
    f.alpha->provided = {Input::kRouterLinks};
    f.beta->provided = {Input::kSwitchLinks, Input::kLeases};
    CHECK(f.manager.inputs({}) ==
          std::set<Input>{Input::kRouterLinks, Input::kSwitchLinks, Input::kLeases});
    CHECK(f.manager.inputs({setting("beta", false)}) == std::set<Input>{Input::kRouterLinks});
    CHECK(f.manager.runningInputs().empty());

    f.beta->fail_start = true;
    f.manager.apply({});
    CHECK(f.manager.runningInputs() == std::set<Input>{Input::kRouterLinks});
}

TEST_CASE("a module name that is registered twice is refused and reported", "[modules]") {
    Fixture f;
    f.manager.add(std::make_unique<RecordingModule>("alpha", std::vector<AlertType>{}));
    const ManagerStatus status = f.manager.status();
    CHECK(status.modules.size() == 2);
    REQUIRE(status.errors.size() == 1);
    CHECK(status.errors[0].find("alpha") != std::string::npos);
}

TEST_CASE("a settings entry for a module that is not there is ignored", "[modules]") {
    Fixture f;
    f.manager.apply(configWith({setting("gamma", true)}));
    CHECK(f.manager.status().modules.size() == 2);
}

TEST_CASE("no plugin directory is no error", "[modules]") {
    Fixture f;
    f.manager.loadPlugins("/nonexistent/marmot/modules");
    CHECK(f.manager.status().modules.size() == 2);
    CHECK(f.manager.status().errors.empty());
}

TEST_CASE("files that are not plugins are refused and reported, others are ignored", "[modules]") {
    const test::TempDir dir;
    dir.write("broken.so", "this is not a shared object");
    dir.write("readme.txt", "ignored");
    Fixture f;
    f.manager.loadPlugins(dir.path());
    const ManagerStatus status = f.manager.status();
    REQUIRE(status.errors.size() == 1);
    CHECK(status.errors[0].find("broken.so") != std::string::npos);
    CHECK(status.modules.size() == 2);
}

}  // namespace
}  // namespace marmot
