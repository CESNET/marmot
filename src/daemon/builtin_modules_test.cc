#include "daemon/builtin_modules.h"

#include <chrono>
#include <expected>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/subject.h"
#include "daemon/config.h"
#include "daemon/module_manager.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"
#include "tests/support/counting_ids.h"
#include "tests/support/deferred_ubus_object.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/notifying_ubus_object.h"
#include "tests/support/private_ubusd.h"
#include "tests/support/run_loop.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;

/// Returns the status of the module @p module in @p manager, empty if there is none.
ModuleStatus statusOf(const ModuleManager& manager, const std::string& module) {
    for (const ModuleReport& report : manager.status().modules) {
        if (report.name == module) {
            return report.status;
        }
    }
    return ModuleStatus{};
}

/// Adds the built-in modules, created with @p connection, to @p manager.
void addBuiltIns(ModuleManager& manager, UbusConnection& connection) {
    for (std::unique_ptr<Module>& module : builtInModules(connection)) {
        manager.add(std::move(module));
    }
}

/// Returns the MAC addresses that @p alerts are about.
std::set<MacAddr> macsOf(const std::vector<Alert>& alerts) {
    std::set<MacAddr> macs;
    for (const Alert& alert : alerts) {
        if (const MacAddr* mac = std::get_if<MacAddr>(&alert.subject)) {
            macs.insert(*mac);
        }
    }
    return macs;
}

/// A module that lets the loop run while it starts, like a lookup on ubus that handles the replies
/// of the earlier modules.
class LoopRunningModule final : public Module {
  public:
    std::string_view name() const override { return "loop"; }

    std::expected<void, std::string> start(Context& /*context*/) override {
        test::runFor(milliseconds{300});
        return {};
    }

    void reload(const ModuleConfig& /*config*/) override {}
    void stop() override {}
    ModuleStatus status() const override { return ModuleStatus{}; }
    std::vector<AlertType> alertTypes() const override { return {}; }
};

TEST_CASE("the neighbours are dumped again when the delayed dump of netifd brings an interface up",
          "[builtin]") {
    const auto loop = Uloop::create().value();
    const auto ubusd = test::PrivateUbusd::start().value();
    const auto server = UbusConnection::connect(ubusd->socketPath()).value();
    const auto client = UbusConnection::connect(ubusd->socketPath()).value();
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core(
        clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
        test::countingIds());
    core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    const auto netifd =
        test::DeferredUbusObject::add(*server, "network.interface", "dump").value_or(nullptr);
    REQUIRE(netifd != nullptr);

    ModuleManager manager(core, timers, clock);
    addBuiltIns(manager, *client);
    manager.apply({});

    // The first dump of the neighbours comes before netifd answered, and nothing follows.
    REQUIRE(test::runUntil([&] {
        return netifd->pending() == 1 && statusOf(manager, "neighbors").counters["dumps_done"] == 1;
    }));
    test::runFor(milliseconds{200});
    REQUIRE(netifd->pending() == 1);
    CHECK(statusOf(manager, "neighbors").counters["dumps"] == 1);

    netifd->complete(
        BlobBuilder::fromJson(R"({"interface":[{"interface":"lan","up":true,"l3_device":"lo"}]})")
            .value());
    REQUIRE(
        test::runUntil([&] { return statusOf(manager, "neighbors").counters["dumps_done"] == 2; }));
    CHECK(statusOf(manager, "links").counters["interfaces"] == 1);
    CHECK(statusOf(manager, "neighbors").counters["dumps"] == 2);
    manager.stop();
    test::settleUbus();
}

TEST_CASE("every device that the sources find during the start raises a new-device alert",
          "[builtin]") {
    const auto loop = Uloop::create().value();
    const auto ubusd = test::PrivateUbusd::start().value();
    const auto server = UbusConnection::connect(ubusd->socketPath()).value();
    const auto client = UbusConnection::connect(ubusd->socketPath()).value();
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    std::vector<Alert> alerts;
    Core core(
        clock, timers, Limits{.max_devices = 10},
        [&](const Alert& alert, AlertEvent) { alerts.push_back(alert); }, test::countingIds());
    core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}, NetworkName{.name = "guest"}});

    // netifd and two access points answer at once, so that their replies arrive while the
    // later modules are still starting.
    std::vector<UbusObject::Method> netifd_methods;
    netifd_methods.push_back({"dump", [](const BlobView&, BlobBuilder& reply) {
                                  reply = BlobBuilder::fromJson(
                                              R"({"interface":[
                                                  {"interface":"lan","up":true,"l3_device":"phy0-ap0"},
                                                  {"interface":"guest","up":true,"l3_device":"phy1-ap0"}]})")
                                              .value_or(BlobBuilder());
                                  return UbusStatus::kOk;
                              }});
    const auto netifd =
        test::NotifyingUbusObject::add(*server, "network.interface", std::move(netifd_methods))
            .value_or(nullptr);
    REQUIRE(netifd != nullptr);
    const auto access_point = [&](const std::string& netdev, const char* clients) {
        std::vector<UbusObject::Method> methods;
        methods.push_back(
            {"get_status", [](const BlobView&, BlobBuilder& reply) {
                 reply =
                     BlobBuilder::fromJson(R"({"phy":"phy0","freq":2412})").value_or(BlobBuilder());
                 return UbusStatus::kOk;
             }});
        methods.push_back({"get_clients", [clients](const BlobView&, BlobBuilder& reply) {
                               reply = BlobBuilder::fromJson(clients).value_or(BlobBuilder());
                               return UbusStatus::kOk;
                           }});
        return test::NotifyingUbusObject::add(*server, "hostapd." + netdev, std::move(methods))
            .value_or(nullptr);
    };
    const auto ap0 = access_point("phy0-ap0", R"({"clients":{
        "02:5a:11:22:33:01":{"authorized":true},"02:5a:11:22:33:02":{"authorized":true}}})");
    const auto ap1 =
        access_point("phy1-ap0", R"({"clients":{"02:5a:11:22:33:03":{"authorized":true}}})");
    REQUIRE((ap0 != nullptr && ap1 != nullptr));

    // The replies of the access points are handled right after the Wi-Fi source, while the
    // modules that follow it are still starting.
    ModuleManager manager(core, timers, clock);
    for (std::unique_ptr<Module>& module : builtInModules(*client)) {
        const bool wifi = module->name() == "wifi";
        manager.add(std::move(module));
        if (wifi) {
            manager.add(std::make_unique<LoopRunningModule>());
        }
    }
    // The rule `new_device` is off by default.
    Config config;
    config.modules.push_back(ModuleSetting{
        .name = "inventory_rules", .enabled = true, .options = {{"new_device_enabled", {"1"}}}});
    manager.apply(config);

    REQUIRE(test::runUntil([&] { return statusOf(manager, "wifi").counters["stations"] == 3; }));
    // The alerts wait for the DHCP leases.
    timers.advance(std::chrono::minutes{2});
    CHECK(alerts.size() == 3);
    CHECK(macsOf(alerts).size() == 3);
    manager.stop();
    test::settleUbus();
}

}  // namespace
}  // namespace marmot
