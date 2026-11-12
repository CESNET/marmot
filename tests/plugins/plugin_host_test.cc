// Tests the plugin loader the way marmotd uses it: this executable exports the core, loads
// plugins that link none of it, and the plugins call back into the core.

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/plugin.h"
#include "daemon/config.h"
#include "daemon/module_manager.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"

namespace marmot {
namespace {

/// The directory with the test plugins, set by CMake.
constexpr const char* kPluginDir = MARMOT_TEST_PLUGIN_DIR;

struct Fixture {
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core{clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()};
    ModuleManager manager{core, timers, clock};
};

/// Returns a configuration with the `module` sections @p modules.
Config configWith(std::vector<ModuleSetting> modules) {
    Config config;
    config.modules = std::move(modules);
    return config;
}

/// Returns whether one of the errors mentions @p text.
bool mentions(const ManagerStatus& status, const std::string& text) {
    return std::ranges::any_of(status.errors, [&](const std::string& error) {
        return error.find(text) != std::string::npos;
    });
}

TEST_CASE("a plugin is loaded and its module runs on the core of the process", "[plugin]") {
    Fixture f;
    f.manager.loadPlugins(kPluginDir);
    const ManagerStatus before = f.manager.status();
    REQUIRE(before.modules.size() == 1);
    CHECK(before.modules[0].name == "plugin_probe");

    f.manager.apply({});
    const MacAddr mac{.bytes = {0x02, 0xAA, 0, 0, 0, 1}};
    // The plugin called Inventory::annotate and AlertManager::fire of this executable.
    CHECK(f.core.inventory.displayName(mac) == "from the plugin");
    CHECK(f.core.alerts.alerts().size() == 1);
    CHECK(f.manager.status().modules[0].status.state == ModuleState::kRunning);
}

TEST_CASE("the module of a plugin gets reloads and stops, and can be unloaded", "[plugin]") {
    Fixture f;
    f.manager.loadPlugins(kPluginDir);
    ModuleSetting setting{.name = "plugin_probe", .enabled = true, .options = {}};
    f.manager.apply(configWith({setting}));
    setting.options["a"] = {"1"};
    f.manager.apply(configWith({setting}));
    CHECK(f.manager.status().modules[0].status.counters.size() == 1);
    CHECK(f.manager.status().modules[0].status.counters.begin()->second == 1);
    f.manager.apply(
        configWith({ModuleSetting{.name = "plugin_probe", .enabled = false, .options = {}}}));
    CHECK(f.manager.status().modules[0].status.state == ModuleState::kStopped);
    // The manager goes out of scope here and unloads the plugin after its module.
}

TEST_CASE("the alert types of a plugin count for the orphan cleanup", "[plugin]") {
    Fixture f;
    f.manager.loadPlugins(kPluginDir);
    CHECK(f.manager.alertTypes({}).contains(AlertType::kScan));
}

TEST_CASE("a plugin with another API version is refused and reported", "[plugin]") {
    Fixture f;
    f.manager.loadPlugins(kPluginDir);
    const ManagerStatus status = f.manager.status();
    CHECK(mentions(status, "wrong_version"));
    CHECK(mentions(status, "API version " + std::to_string(kPluginApiVersion + 1000)));
}

TEST_CASE("a library without the entry is refused and reported", "[plugin]") {
    Fixture f;
    f.manager.loadPlugins(kPluginDir);
    CHECK(mentions(f.manager.status(), "no_entry"));
    CHECK(mentions(f.manager.status(), "marmot_plugin_entry"));
}

}  // namespace
}  // namespace marmot
