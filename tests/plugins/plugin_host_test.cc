// Tests the plugin loader the way marmotd uses it: this executable exports the core, loads
// plugins that link none of it, and the plugins call back into the core.

#include <algorithm>
#include <expected>
#include <memory>
#include <string>
#include <string_view>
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
#include "modules/sinks/channel.h"
#include "modules/sinks/notification.h"
#include "modules/sinks/notifier.h"
#include "openwrt/http_client.h"
#include "tests/plugins/probe_events.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"

namespace marmot {

namespace test {
namespace {

/// The events that the probe plugin reported, in order.
std::vector<std::string>& probeLog() {
    static std::vector<std::string> log;
    return log;
}

}  // namespace

void probeEvent(std::string_view event) { probeLog().emplace_back(event); }

}  // namespace test

namespace {

using test::probeLog;

/// The directory with the test plugins, set by CMake.
constexpr const char* kPluginDir = MARMOT_TEST_PLUGIN_DIR;

struct Fixture {
    Fixture() { probeLog().clear(); }

    /// Returns a manager that adds the channel types of its plugins to the Notifier.
    std::unique_ptr<ModuleManager> managerWithNotifier() {
        return std::make_unique<ModuleManager>(core, timers, clock, &notifier);
    }

    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    HttpClient http;
    Notifier notifier{clock, timers, http, [](int, const std::string&) {}};
    Core core{clock, timers, Limits{.max_devices = 10},
              [this](const Alert& alert, AlertEvent event) {
                  notifier.send(makeNotification(alert, event, core, clock, "router"));
              },
              test::countingIds()};
    ModuleManager manager{core, timers, clock};
};

/// A channel type called probe that is not from the plugin.
class OtherProbeType final : public ChannelType {
  public:
    std::string_view name() const override { return "probe"; }

    std::expected<void, std::string> check(const ChannelOptions& /*options*/) const override {
        return {};
    }

    std::string render(const ChannelOptions& /*options*/,
                       const Notification& /*notification*/) override {
        return "";
    }

    std::unique_ptr<Delivery> deliver(const ChannelOptions& /*options*/,
                                      const std::string& /*message*/,
                                      Callback /*callback*/) override {
        return nullptr;
    }
};

/// The configuration of a channel called `mail` of the type probe.
ChannelConfig probeChannel() {
    return ChannelConfig{.name = "mail",
                         .type = "probe",
                         .enabled = true,
                         .min_severity = Severity::kInfo,
                         .detail_level = DetailLevel::kFull,
                         .options = {}};
}

/// Returns whether the Notifier has a type called probe.
bool hasProbeType(const Notifier& notifier) {
    const std::vector<std::string> names = notifier.typeNames();
    return std::ranges::find(names, "probe") != names.end();
}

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

TEST_CASE("the channel type of a plugin is added to the Notifier", "[plugin]") {
    Fixture f;
    f.manager.loadPlugins(kPluginDir);
    CHECK_FALSE(hasProbeType(f.notifier));
    // Without a Notifier the type is not even created.
    CHECK(probeLog().empty());

    const auto manager = f.managerWithNotifier();
    manager->loadPlugins(kPluginDir);
    CHECK(hasProbeType(f.notifier));
    CHECK(f.notifier.configure({probeChannel()}).empty());
    CHECK(f.notifier.status().size() == 1);
}

TEST_CASE("the manager removes the channel type before it destroys it", "[plugin]") {
    Fixture f;
    auto manager = f.managerWithNotifier();
    manager->loadPlugins(kPluginDir);
    f.notifier.configure({probeChannel()});
    manager->apply({});
    // The alert of start() is on its way, the delivery of the channel never ends.
    probeLog().clear();

    manager.reset();
    // The module sent through the type from stop(), then the channel went with its delivery.
    CHECK(probeLog() ==
          std::vector<std::string>{"render stopping", "delivery destroyed", "type destroyed"});
    CHECK_FALSE(hasProbeType(f.notifier));
    CHECK(f.notifier.status().empty());
}

TEST_CASE("a channel type whose name is taken is refused and reported", "[plugin]") {
    OtherProbeType other;  // Before the fixture, so that it outlives the Notifier.
    Fixture f;
    REQUIRE(f.notifier.addType(other));
    auto manager = f.managerWithNotifier();
    manager->loadPlugins(kPluginDir);
    CHECK(mentions(manager->status(), "channel type probe exists already"));
    // The refused type is destroyed at once.
    CHECK(probeLog() == std::vector<std::string>{"type destroyed"});

    f.notifier.configure({probeChannel()});
    manager.reset();
    // The manager removes only what it added.
    CHECK(hasProbeType(f.notifier));
    CHECK(f.notifier.status().size() == 1);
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
