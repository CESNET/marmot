#include <chrono>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "modules/analyzers/inventory_rules.h"
#include "tests/scenarios/scenario.h"

namespace marmot::test {
namespace {

using std::chrono::hours;
using std::chrono::minutes;

/// The `inventory_rules` analyzer running on the Core of a scenario.
struct Rules {
    /// Starts the analyzer on the current Core of @p scenario, with the options @p options.
    explicit Rules(Scenario& scenario, ModuleConfig options = ModuleConfig{})
        : context{.core = *scenario.core,
                  .timers = scenario.timers,
                  .clock = scenario.clock,
                  .config = std::move(options)} {
        REQUIRE(analyzer.start(context).has_value());
    }

    Context context;          ///< What the analyzer runs with.
    InventoryRules analyzer;  ///< Under test.
};

/// Returns the value of the detail @p key of @p alert, empty if it has none.
std::string detail(const Alert& alert, const std::string& key) {
    for (const Detail& item : alert.details) {
        if (item.key == key) {
            return item.value;
        }
    }
    return "";
}

TEST_CASE("a new device raises an alert with its address", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");

    REQUIRE(s.notified.size() == 1);
    const Alert& alert = s.notified[0];
    CHECK(alert.type == AlertType::kNewDevice);
    CHECK(alert.subject == Subject{mac(2)});
    CHECK(alert.summary == "New device 192.168.1.11");
    CHECK(detail(alert, "mac") == mac(2).toString());
    CHECK(detail(alert, "ip") == "192.168.1.11");
    CHECK(detail(alert, "name").empty());
    CHECK(rules.analyzer.status().counters["alerts"] == 1);
}

TEST_CASE("the alert names the device when it has a name", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.leaseSeen(mac(3),
                                LeaseObservation{.ip = ip("192.168.1.12"),
                                                 .hostname = "android-1234",
                                                 .client_id = "",
                                                 .expires = s.clock.monotonicNow() + hours{1}});

    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].summary == "New device android-1234");
    CHECK(detail(s.notified[0], "name") == "android-1234");
    CHECK(detail(s.notified[0], "ip") == "192.168.1.12");
}

TEST_CASE("a device that is known raises no second alert", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.core->inventory.fdbEntry(mac(2), routerPort("lan1"));
    CHECK(s.notified.size() == 1);
}

TEST_CASE("a device that was restored by a restart raises no alert", "[rules]") {
    Scenario s;
    {
        Rules rules(s);
        s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
        REQUIRE(s.notified.size() == 1);
    }

    s.restart();
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    CHECK(s.notified.empty());
    s.core->inventory.neighborSeen(mac(4), ip("192.168.1.14"), "br-lan");
    CHECK(s.notified.size() == 1);
}

TEST_CASE("a stopped analyzer raises no alert", "[rules]") {
    Scenario s;
    Rules rules(s);
    rules.analyzer.stop();
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    CHECK(s.notified.empty());
    CHECK(rules.analyzer.status().state == ModuleState::kStopped);
    CHECK(rules.analyzer.alertTypes() == std::vector<AlertType>{AlertType::kNewDevice,
                                                                AlertType::kDeviceGone,
                                                                AlertType::kIpWithoutLease});
    rules.analyzer.reload(ModuleConfig{});
}

TEST_CASE("the new device rule can be disabled and the bad option is reported", "[rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"new_device_enabled", {"0"}}}});
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    CHECK(s.notified.empty());

    rules.analyzer.reload(ModuleConfig{.options = {{"new_device_enabled", {"maybe"}}}});
    CHECK(rules.analyzer.status().message == "ignored options: new_device_enabled");
    s.core->inventory.neighborSeen(mac(3), ip("192.168.1.12"), "br-lan");
    CHECK(s.notified.size() == 1);
}

/// Adds an important device that was just seen online.
void addImportant(Scenario& s, uint8_t last) {
    s.core->inventory.neighborSeen(mac(last), ip("192.168.1.11"), "br-lan");
    s.core->inventory.annotate(mac(last),
                               UserAnnotation{.name = "", .important = true, .description = ""});
}

/// Returns whether the alert of an important device is open.
bool goneOpen(const Scenario& s, uint8_t last) {
    bool open = false;
    const Subject subject = mac(last);
    s.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        open = open ||
               (alert.type == AlertType::kDeviceGone && alert.subject == subject && isOpen(alert));
    });
    return open;
}

TEST_CASE("an important device that is offline keeps a device_gone alert until it is back",
          "[rules]") {
    Scenario s;
    Rules rules(s);
    addImportant(s, 2);
    s.advance(minutes{12});
    REQUIRE(goneOpen(s, 2));
    REQUIRE(s.notified.size() == 2);
    CHECK(s.notified[1].summary == "00:11:22:33:44:02 is offline");

    s.advance(minutes{10});
    CHECK(s.core->alerts.alerts().size() == 2);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(minutes{7});
    CHECK_FALSE(goneOpen(s, 2));
    CHECK(s.notified.size() == 3);
}

TEST_CASE("a device that is not important any more ends its alert", "[rules]") {
    Scenario s;
    Rules rules(s);
    addImportant(s, 2);
    s.advance(minutes{12});
    REQUIRE(goneOpen(s, 2));

    s.core->inventory.removeAnnotation(mac(2));
    s.advance(minutes{7});
    CHECK_FALSE(goneOpen(s, 2));
}

TEST_CASE("an important device that was never offline raises nothing", "[rules]") {
    Scenario s;
    Rules rules(s);
    addImportant(s, 2);
    s.advance(minutes{9});
    CHECK(s.notified.size() == 1);
    CHECK_FALSE(goneOpen(s, 2));
}

TEST_CASE("a loaded device_gone alert stays open while the presence is unknown", "[rules]") {
    Scenario s;
    {
        Rules rules(s);
        addImportant(s, 2);
        s.advance(minutes{12});
        REQUIRE(goneOpen(s, 2));
    }

    s.restart();
    s.notified.clear();
    Rules rules(s);
    s.advance(minutes{5});
    CHECK(goneOpen(s, 2));
    CHECK(s.notified.empty());

    // It is seen again, so the first decided level resolves the loaded alert without a reopen.
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(minutes{7});
    CHECK_FALSE(goneOpen(s, 2));
    CHECK(s.notified.size() == 1);
    CHECK(s.core->alerts.alerts().size() == 2);
}

TEST_CASE("a loaded device_gone alert is folded when the device is still offline", "[rules]") {
    Scenario s;
    {
        Rules rules(s);
        addImportant(s, 2);
        s.advance(minutes{12});
    }

    s.restart();
    s.notified.clear();
    Rules rules(s);
    s.advance(minutes{20});
    CHECK(goneOpen(s, 2));
    CHECK(s.notified.empty());
    CHECK(s.core->alerts.alerts().size() == 2);
}

TEST_CASE("disabling the device_gone rule resolves what it reported", "[rules]") {
    Scenario s;
    Rules rules(s);
    addImportant(s, 2);
    s.advance(minutes{12});
    REQUIRE(goneOpen(s, 2));

    rules.analyzer.reload(ModuleConfig{.options = {{"device_gone_enabled", {"0"}}}});
    s.advance(minutes{6});
    CHECK_FALSE(goneOpen(s, 2));
}

/// Keeps the device @p last online at 192.168.1.11 for @p count minutes.
void keepOnline(Scenario& s, uint8_t last, int count) {
    for (int i = 0; i < count; ++i) {
        s.advance(minutes{1});
        s.core->inventory.neighborSeen(mac(last), ip("192.168.1.11"), "br-lan");
    }
}

/// Gives the device @p last a lease of 192.168.1.11 for the next @p lifetime.
void lease(Scenario& s, uint8_t last, Duration lifetime) {
    s.core->inventory.leaseSeen(mac(last),
                                LeaseObservation{.ip = ip("192.168.1.11"),
                                                 .hostname = "",
                                                 .client_id = "",
                                                 .expires = s.clock.monotonicNow() + lifetime});
}

/// Returns whether an `ip_without_lease` alert is open.
bool unleasedOpen(const Scenario& s) {
    bool open = false;
    s.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        open = open || (alert.type == AlertType::kIpWithoutLease && isOpen(alert));
    });
    return open;
}

TEST_CASE("an address without a lease alerts after the grace time", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->onWallTimeUsable();
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    keepOnline(s, 2, 29);
    CHECK_FALSE(unleasedOpen(s));
    keepOnline(s, 2, 3);
    REQUIRE(unleasedOpen(s));

    const Alert& alert = s.notified.back();
    CHECK(alert.subject == Subject{mac(2)});
    CHECK(alert.key == "192.168.1.11");
    CHECK(alert.summary == "00:11:22:33:44:02 uses 192.168.1.11 without a DHCP lease");
    CHECK(detail(alert, "ip") == "192.168.1.11");

    lease(s, 2, hours{1});
    s.advance(minutes{7});
    CHECK_FALSE(unleasedOpen(s));
}

TEST_CASE("nothing is judged while the wall time is not usable", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    keepOnline(s, 2, 40);
    CHECK_FALSE(unleasedOpen(s));

    // The grace time counts from the first tick that can judge.
    s.core->onWallTimeUsable();
    keepOnline(s, 2, 29);
    CHECK_FALSE(unleasedOpen(s));
    keepOnline(s, 2, 3);
    CHECK(unleasedOpen(s));
}

TEST_CASE("a leased address, an offline device and a lapsed lease", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->onWallTimeUsable();
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    lease(s, 2, hours{2});
    keepOnline(s, 2, 40);
    CHECK_FALSE(unleasedOpen(s));

    // The lease runs out while the device stays.
    keepOnline(s, 2, 120);
    CHECK(unleasedOpen(s));

    // The device leaves, so the address is not in use any more.
    s.advance(minutes{20});
    CHECK_FALSE(unleasedOpen(s));
}

TEST_CASE("a loaded ip_without_lease alert stays open and is resolved by the first lease",
          "[rules]") {
    Scenario s;
    s.core->onWallTimeUsable();
    {
        Rules rules(s);
        s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
        keepOnline(s, 2, 32);
        REQUIRE(unleasedOpen(s));
    }

    s.restart();
    s.core->onWallTimeUsable();
    s.notified.clear();
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    keepOnline(s, 2, 3);
    CHECK(unleasedOpen(s));
    CHECK(s.notified.empty());

    lease(s, 2, hours{1});
    keepOnline(s, 2, 8);
    CHECK_FALSE(unleasedOpen(s));
    CHECK(s.notified.size() == 1);
}

TEST_CASE("the lease rule can be disabled and its grace time set", "[rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"lease_grace_min", {"5"}}}});
    s.core->onWallTimeUsable();
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    keepOnline(s, 2, 7);
    REQUIRE(unleasedOpen(s));

    rules.analyzer.reload(ModuleConfig{.options = {{"ip_without_lease_enabled", {"0"}}}});
    keepOnline(s, 2, 7);
    CHECK_FALSE(unleasedOpen(s));
}

}  // namespace
}  // namespace marmot::test
