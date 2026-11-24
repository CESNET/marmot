#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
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
using std::chrono::seconds;

/// Returns @p config with the rule `new_device` on, unless it says otherwise. It is off by
/// default, and most tests count on its alerts.
ModuleConfig withNewDevice(ModuleConfig config) {
    config.options.try_emplace("new_device_enabled", std::vector<std::string>{"1"});
    return config;
}

/// The `inventory_rules` analyzer running on the Core of a scenario, with `new_device` on unless
/// the options say otherwise.
struct Rules {
    /// Starts the analyzer on the current Core of @p scenario, with the options @p options.
    explicit Rules(Scenario& scenario, ModuleConfig options = ModuleConfig{})
        : context{.core = *scenario.core,
                  .timers = scenario.timers,
                  .clock = scenario.clock,
                  .config = withNewDevice(std::move(options))} {
        REQUIRE(analyzer.start(context).has_value());
    }

    /// Gives the options @p options to the analyzer.
    void reload(ModuleConfig options) { analyzer.reload(withNewDevice(std::move(options))); }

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
    s.advance(minutes{2});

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

TEST_CASE("the alert names the IPv4 address before an IPv6 one", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("fe80::aa:ff:fe00:502"), "br-lan");
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.10"), "br-lan");
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.core->inventory.neighborSeen(mac(3), ip("fe80::3"), "br-lan");
    s.core->inventory.neighborSeen(mac(3), ip("fd00::3"), "br-lan");
    s.core->inventory.neighborSeen(mac(3), ip("fe80::4"), "br-lan");
    s.core->inventory.neighborSeen(mac(4), ip("fe80::5"), "br-lan");
    s.core->inventory.neighborSeen(mac(4), ip("fe80::6"), "br-lan");
    s.advance(minutes{2});

    REQUIRE(s.notified.size() == 3);
    std::map<Subject, std::string> summaries;
    for (const Alert& alert : s.notified) {
        summaries[alert.subject] = alert.summary;
    }
    CHECK(summaries[Subject{mac(2)}] == "New device 192.168.1.11");
    CHECK(summaries[Subject{mac(3)}] == "New device fd00::3");
    CHECK(summaries[Subject{mac(4)}] == "New device fe80::6");
}

TEST_CASE("the alert names the device when it has a name", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.leaseSeen(mac(3),
                                LeaseObservation{.ip = ip("192.168.1.12"),
                                                 .hostname = "android-1234",
                                                 .client_id = "",
                                                 .expires = s.clock.monotonicNow() + hours{1}});
    s.advance(minutes{2});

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
    s.advance(minutes{2});
    CHECK(s.notified.size() == 1);
}

TEST_CASE("a device that was restored by a restart raises no alert", "[rules]") {
    Scenario s;
    {
        Rules rules(s);
        s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
        s.advance(minutes{2});
        REQUIRE(s.notified.size() == 1);
    }

    s.restart();
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.core->inventory.neighborSeen(mac(4), ip("192.168.1.14"), "br-lan");
    s.advance(minutes{2});
    CHECK(s.notified.size() == 1);
}

TEST_CASE("a device that waits for its lease is alerted when the analyzer stops", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(seconds{20});
    REQUIRE(s.notified.empty());
    s.core->inventory.leaseSeen(mac(2),
                                LeaseObservation{.ip = ip("192.168.1.11"),
                                                 .hostname = "tablet",
                                                 .client_id = "",
                                                 .expires = s.clock.monotonicNow() + hours{1}});

    rules.analyzer.stop();
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].type == AlertType::kNewDevice);
    CHECK(s.notified[0].subject == Subject{mac(2)});
    CHECK(s.notified[0].summary == "New device tablet");

    // It is not alerted twice.
    s.advance(minutes{2});
    CHECK(s.notified.size() == 1);
}

TEST_CASE("a stopped analyzer raises no alert", "[rules]") {
    Scenario s;
    Rules rules(s);
    rules.analyzer.stop();
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(minutes{2});
    CHECK(s.notified.empty());
    CHECK(rules.analyzer.status().state == ModuleState::kStopped);
    CHECK(rules.analyzer.alertTypes() ==
          std::vector<AlertType>{AlertType::kNewDevice, AlertType::kDeviceGone,
                                 AlertType::kIpWithoutLease, AlertType::kNewOpenPort});
    rules.reload(ModuleConfig{});
}

TEST_CASE("the new device rule can be disabled and the bad option is reported", "[rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"new_device_enabled", {"0"}}}});
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(minutes{2});
    CHECK(s.notified.empty());

    // A value that is not a flag gives the default, which is off.
    rules.reload(ModuleConfig{.options = {{"new_device_enabled", {"maybe"}}}});
    CHECK(rules.analyzer.status().message == "ignored options: new_device_enabled");
    s.core->inventory.neighborSeen(mac(3), ip("192.168.1.12"), "br-lan");
    s.advance(minutes{2});
    CHECK(s.notified.empty());
}

TEST_CASE("the new device rule is off by default and only later devices alert when it is turned on",
          "[rules]") {
    Scenario s;
    Context context{
        .core = *s.core, .timers = s.timers, .clock = s.clock, .config = ModuleConfig{}};
    InventoryRules analyzer;
    REQUIRE(analyzer.start(context).has_value());
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(minutes{2});
    CHECK(s.notified.empty());
    CHECK(s.core->inventory.device(mac(2)) != nullptr);

    analyzer.reload(withNewDevice(ModuleConfig{}));
    s.advance(minutes{2});
    CHECK(s.notified.empty());
    s.core->inventory.neighborSeen(mac(3), ip("192.168.1.12"), "br-lan");
    s.advance(minutes{2});
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].summary == "New device 192.168.1.12");
}

TEST_CASE("a new device waits for its lease before it alerts", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(minutes{1} - std::chrono::seconds{1});
    CHECK(s.notified.empty());
    s.core->inventory.leaseSeen(mac(2),
                                LeaseObservation{.ip = ip("192.168.1.11"),
                                                 .hostname = "laptop",
                                                 .client_id = "",
                                                 .expires = s.clock.monotonicNow() + hours{1}});
    s.advance(minutes{1});

    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].summary == "New device laptop");
}

TEST_CASE("a device that is gone by the decision raises nothing", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.core->inventory.forgetDevice(mac(2));
    s.advance(minutes{2});
    CHECK(s.notified.empty());
}

/// Gives the device @p last a lease with the hostname and client ID.
void leaseWithName(Scenario& s, const MacAddr& address, std::string_view hostname,
                   std::string_view client_id) {
    s.core->inventory.leaseSeen(address,
                                LeaseObservation{.ip = ip("192.168.1.20"),
                                                 .hostname = hostname,
                                                 .client_id = client_id,
                                                 .expires = s.clock.monotonicNow() + hours{1}});
}

TEST_CASE("a randomized address with the client ID or hostname of a known device is suppressed",
          "[rules]") {
    Scenario s;
    const MacAddr known = mac(2);
    const MacAddr random = MacAddr{.bytes = {0x02, 0x11, 0x22, 0x33, 0x44, 0x05}};
    const MacAddr other = MacAddr{.bytes = {0x02, 0x11, 0x22, 0x33, 0x44, 0x06}};
    const MacAddr third = MacAddr{.bytes = {0x02, 0x11, 0x22, 0x33, 0x44, 0x07}};
    leaseWithName(s, known, "phone", "01:aa");
    s.advance(seconds{1});
    Rules rules(s);
    leaseWithName(s, random, "other-name", "01:aa");
    leaseWithName(s, other, "phone", "");
    leaseWithName(s, third, "unique", "");
    s.advance(minutes{2});

    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].subject == Subject{third});
    CHECK(rules.analyzer.status().counters["suppressed"] == 2);
}

TEST_CASE("of two new randomized devices with one hostname only the first alerts", "[rules]") {
    Scenario s;
    Rules rules(s);
    const MacAddr first = MacAddr{.bytes = {0x02, 0x11, 0x22, 0x33, 0x44, 0x05}};
    const MacAddr second = MacAddr{.bytes = {0x02, 0x11, 0x22, 0x33, 0x44, 0x06}};
    leaseWithName(s, first, "phone", "");
    s.advance(seconds{5});
    leaseWithName(s, second, "phone", "");
    s.advance(minutes{2});

    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].subject == Subject{first});
    CHECK(rules.analyzer.status().counters["suppressed"] == 1);
}

TEST_CASE("a hardware address with a known hostname still alerts", "[rules]") {
    Scenario s;
    leaseWithName(s, mac(2), "phone", "");
    Rules rules(s);
    leaseWithName(s, mac(3), "phone", "");
    s.advance(minutes{2});
    CHECK(s.notified.size() == 1);
    CHECK(rules.analyzer.status().counters["suppressed"] == 0);
}

TEST_CASE("devices beyond the waiting limit alert at once", "[rules]") {
    Scenario s(1000);
    Rules rules(s);
    for (int i = 0; i < 260; ++i) {
        s.core->inventory.neighborSeen(MacAddr{.bytes = {0, 1, 2, 3, static_cast<uint8_t>(i / 256),
                                                         static_cast<uint8_t>(i % 256)}},
                                       ip("192.168.1.11"), "br-lan");
    }
    CHECK(s.notified.size() == 4);
    s.advance(minutes{2});
    CHECK(s.notified.size() == 260);
}

/// Returns the `new_open_port` alerts that were handed to the sinks.
std::vector<Alert> openPortAlerts(const Scenario& s) {
    std::vector<Alert> found;
    for (const Alert& alert : s.notified) {
        if (alert.type == AlertType::kNewOpenPort) {
            found.push_back(alert);
        }
    }
    return found;
}

TEST_CASE("the first services of a device are learned quietly and a later one alerts", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 22, "SSH-2.0");
    s.advance(hours{3});
    s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 80, "");
    CHECK(openPortAlerts(s).empty());

    s.advance(hours{22});
    s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 8080, "nginx");
    const std::vector<Alert> alerts = openPortAlerts(s);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{mac(2)});
    CHECK(alerts[0].key == "8080");
    CHECK(alerts[0].summary == "00:11:22:33:44:02 opened TCP port 8080");
    CHECK(detail(alerts[0], "port") == "8080");
    CHECK(detail(alerts[0], "banner") == "nginx");
}

TEST_CASE("the learning time and the rule are options", "[rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"service_learning_h", {"1"}}}});
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 22, "");
    s.advance(minutes{90});
    s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 80, "");
    CHECK(openPortAlerts(s).size() == 1);

    rules.reload(ModuleConfig{.options = {{"new_open_port_enabled", {"0"}}}});
    s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 81, "");
    CHECK(openPortAlerts(s).size() == 1);
}

TEST_CASE("a restart does not restart the learning or repeat an alert", "[rules]") {
    Scenario s;
    {
        Rules rules(s, ModuleConfig{.options = {{"service_learning_h", {"1"}}}});
        s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
        s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 22, "");
        s.advance(minutes{90});
        s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 80, "");
        REQUIRE(openPortAlerts(s).size() == 1);
    }

    // The services come back with their first_seen, so the device is not new to the analyzer.
    s.restart();
    Rules rules(s, ModuleConfig{.options = {{"service_learning_h", {"1"}}}});
    const Device* device = s.core->inventory.device(mac(2));
    REQUIRE(device != nullptr);
    REQUIRE(device->services.size() == 2);
    s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 22, "");
    s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 80, "");
    CHECK(openPortAlerts(s).empty());

    // A port that is new after the restart alerts, the learning period is over.
    s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 8080, "");
    CHECK(openPortAlerts(s).size() == 1);
}

/// Adds a watched device that was just seen online.
void addWatched(Scenario& s, uint8_t last) {
    s.core->inventory.neighborSeen(mac(last), ip("192.168.1.11"), "br-lan");
    s.core->inventory.annotate(mac(last),
                               UserAnnotation{.name = "", .watched = true, .description = ""});
}

/// Returns whether the alert of a watched device is open.
bool goneOpen(const Scenario& s, uint8_t last) {
    bool open = false;
    const Subject subject = mac(last);
    s.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        open = open ||
               (alert.type == AlertType::kDeviceGone && alert.subject == subject && isOpen(alert));
    });
    return open;
}

TEST_CASE("a watched device that is offline keeps a device_gone alert until it is back",
          "[rules]") {
    Scenario s;
    Rules rules(s);
    addWatched(s, 2);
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

TEST_CASE("a device that is not watched any more ends its alert", "[rules]") {
    Scenario s;
    Rules rules(s);
    addWatched(s, 2);
    s.advance(minutes{12});
    REQUIRE(goneOpen(s, 2));

    s.notified.clear();
    s.core->inventory.removeAnnotation(mac(2));
    s.advance(minutes{1});
    // It closes at the next evaluation, without the flap window, as untracked.
    CHECK_FALSE(goneOpen(s, 2));
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].closure == Closure::kUntracked);
}

TEST_CASE("a watched device that was never offline raises nothing", "[rules]") {
    Scenario s;
    Rules rules(s);
    addWatched(s, 2);
    s.advance(minutes{9});
    CHECK(s.notified.size() == 1);
    CHECK_FALSE(goneOpen(s, 2));
}

TEST_CASE("a loaded device_gone alert stays open while the presence is unknown", "[rules]") {
    Scenario s;
    {
        Rules rules(s);
        addWatched(s, 2);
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
        addWatched(s, 2);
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
    addWatched(s, 2);
    s.advance(minutes{12});
    REQUIRE(goneOpen(s, 2));

    rules.reload(ModuleConfig{.options = {{"device_gone_enabled", {"0"}}}});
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

    rules.reload(ModuleConfig{.options = {{"ip_without_lease_enabled", {"0"}}}});
    keepOnline(s, 2, 7);
    CHECK_FALSE(unleasedOpen(s));
}

TEST_CASE("device_gone is reported on every tick and follows the ignore rules", "[rules]") {
    Scenario s;
    Rules rules(s);
    addWatched(s, 2);
    s.advance(minutes{12});
    REQUIRE(goneOpen(s, 2));
    const uint64_t id = s.notified.back().id;
    s.advance(minutes{5});
    CHECK(s.core->alerts.find(id)->count == 1);
    CHECK(s.core->alerts.find(id)->last == s.clock.monotonicNow());

    const auto rule = s.core->alerts.addIgnore(AlertType::kDeviceGone, mac(2));
    REQUIRE(rule.has_value());
    CHECK_FALSE(goneOpen(s, 2));
    s.advance(minutes{3});
    CHECK_FALSE(goneOpen(s, 2));
    // The deleted rule lets the next tick open the alert again.
    s.core->alerts.removeIgnore(rule.value_or(0));
    s.advance(minutes{1});
    CHECK(goneOpen(s, 2));

    // The device returns while a rule ignores the alert, so it does not come back.
    const auto again = s.core->alerts.addIgnore(AlertType::kDeviceGone, mac(2));
    REQUIRE(again.has_value());
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(minutes{2});
    s.core->alerts.removeIgnore(again.value_or(0));
    s.advance(minutes{3});
    CHECK_FALSE(goneOpen(s, 2));
}

TEST_CASE("ip_without_lease is reported on every tick and follows the ignore rules", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->onWallTimeUsable();
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    keepOnline(s, 2, 32);
    REQUIRE(unleasedOpen(s));
    const size_t alerts = s.core->alerts.alerts().size();
    keepOnline(s, 2, 5);
    CHECK(s.core->alerts.alerts().size() == alerts);

    const auto rule = s.core->alerts.addIgnore(AlertType::kIpWithoutLease, mac(2));
    REQUIRE(rule.has_value());
    CHECK_FALSE(unleasedOpen(s));
    keepOnline(s, 2, 3);
    CHECK_FALSE(unleasedOpen(s));
    s.core->alerts.removeIgnore(rule.value_or(0));
    keepOnline(s, 2, 2);
    CHECK(unleasedOpen(s));

    // The device gets a lease while a rule ignores the alert, so it does not come back.
    const auto again = s.core->alerts.addIgnore(AlertType::kIpWithoutLease, mac(2));
    REQUIRE(again.has_value());
    lease(s, 2, hours{2});
    keepOnline(s, 2, 3);
    s.core->alerts.removeIgnore(again.value_or(0));
    keepOnline(s, 2, 3);
    CHECK_FALSE(unleasedOpen(s));
}

/// Returns the alerts counter of the analyzer.
uint64_t counted(const Rules& rules) { return rules.analyzer.status().counters["alerts"]; }

/// Checks that the analyzer counted @p count alerts, the last at @p at.
void expectCount(const Rules& rules, uint64_t count, TimePoint at) {
    CHECK(counted(rules) == count);
    CHECK(rules.analyzer.status().last_data == at);
}

/// Checks that the count stays after more time, a reload with the same options and more time.
void holdsCount(Scenario& s, Rules& rules, uint64_t count, TimePoint at) {
    s.advance(minutes{3});
    rules.reload(ModuleConfig{});
    s.advance(minutes{1});
    expectCount(rules, count, at);
}

TEST_CASE("a reload keeps a new device that waits for its lease", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(seconds{20});
    rules.reload(ModuleConfig{});
    CHECK(s.notified.empty());

    // The delay counts from the appearance, not from the reload.
    s.advance(seconds{20});
    CHECK(s.notified.empty());
    s.advance(minutes{1});
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].type == AlertType::kNewDevice);
}

TEST_CASE("a reload keeps the grace time of an address without a lease", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->onWallTimeUsable();
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    keepOnline(s, 2, 15);
    rules.reload(ModuleConfig{});
    keepOnline(s, 2, 14);
    CHECK_FALSE(unleasedOpen(s));
    keepOnline(s, 2, 3);
    CHECK(unleasedOpen(s));
}

// A rule made again would pass too, because it takes the gone devices from the open alerts.
TEST_CASE("a reload keeps a device_gone alert and counts it once", "[rules]") {
    Scenario s;
    Rules rules(s);
    addWatched(s, 2);
    s.advance(minutes{12});
    REQUIRE(goneOpen(s, 2));
    REQUIRE(counted(rules) == 2);

    rules.reload(ModuleConfig{});
    s.advance(minutes{5});
    CHECK(goneOpen(s, 2));
    CHECK(counted(rules) == 2);
    CHECK(s.notified.size() == 2);
}

TEST_CASE("disabling new_device drops a device that waits for its lease", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(seconds{20});
    rules.reload(ModuleConfig{.options = {{"new_device_enabled", {"0"}}}});
    CHECK(s.notified.empty());

    s.advance(minutes{2});
    CHECK(s.notified.empty());
    rules.analyzer.stop();
    CHECK(s.notified.empty());
    CHECK(counted(rules) == 0);
}

TEST_CASE("new_device counts what it detected", "[rules]") {
    Scenario s;
    const TimePoint start = s.clock.monotonicNow();
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());
    // The device waits for the tick of the first minute.
    s.advance(minutes{2});
    expectCount(rules, 1, start + minutes{1});
    holdsCount(s, rules, 1, start + minutes{1});
}

TEST_CASE("device_gone counts what it detected", "[rules]") {
    Scenario s;
    const TimePoint start = s.clock.monotonicNow();
    Rules rules(s);
    addWatched(s, 2);
    s.advance(minutes{1});
    expectCount(rules, 1, start + minutes{1});
    while (counted(rules) < 2 && s.clock.monotonicNow() < start + minutes{30}) {
        s.advance(minutes{1});
    }
    const TimePoint at = s.clock.monotonicNow();
    expectCount(rules, 2, at);
    holdsCount(s, rules, 2, at);
}

TEST_CASE("ip_without_lease counts what it detected", "[rules]") {
    Scenario s;
    const TimePoint start = s.clock.monotonicNow();
    Rules rules(s);
    s.core->onWallTimeUsable();
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    keepOnline(s, 2, 2);
    expectCount(rules, 1, start + minutes{1});
    while (counted(rules) < 2 && s.clock.monotonicNow() < start + minutes{60}) {
        keepOnline(s, 2, 1);
    }
    const TimePoint at = s.clock.monotonicNow();
    expectCount(rules, 2, at);
    keepOnline(s, 2, 3);
    rules.reload(ModuleConfig{});
    keepOnline(s, 2, 1);
    expectCount(rules, 2, at);
}

TEST_CASE("new_open_port counts what it detected", "[rules]") {
    Scenario s;
    const TimePoint start = s.clock.monotonicNow();
    Rules rules(s, ModuleConfig{.options = {{"service_learning_h", {"1"}}}});
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 22, "");
    s.advance(minutes{90});
    expectCount(rules, 1, start + minutes{1});
    s.core->inventory.serviceSeen(mac(2), ip("192.168.1.11"), 80, "");
    const TimePoint at = s.clock.monotonicNow();
    expectCount(rules, 2, at);
    holdsCount(s, rules, 2, at);
}

TEST_CASE("a suppressed device is not an alert and not data", "[rules]") {
    Scenario s;
    leaseWithName(s, mac(2), "phone", "");
    s.advance(seconds{1});
    Rules rules(s);
    const MacAddr random = MacAddr{.bytes = {0x02, 0x11, 0x22, 0x33, 0x44, 0x05}};
    leaseWithName(s, random, "phone", "");
    s.advance(minutes{2});
    // It is no alert, and it does not count as data.
    CHECK(rules.analyzer.status().counters["suppressed"] == 1);
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());
    s.advance(minutes{3});
    rules.reload(ModuleConfig{});
    s.advance(minutes{1});
    CHECK(rules.analyzer.status().counters["suppressed"] == 1);
    CHECK(counted(rules) == 0);
}

TEST_CASE("a stopped analyzer that starts again works as a new one", "[rules]") {
    Scenario s;
    Rules rules(s);
    // The Core has its own timer, so the count is relative. No alert is open, and the
    // AlertManager makes no timers anyway.
    const size_t running = s.timers.armed();
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(seconds{20});
    REQUIRE(s.notified.empty());

    // The device that waits is decided at the stop.
    rules.analyzer.stop();
    CHECK(s.timers.armed() == running - 1);
    REQUIRE(s.notified.size() == 1);
    REQUIRE(rules.analyzer.start(rules.context).has_value());
    CHECK(s.timers.armed() == running);
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());

    // It is not decided again after the delay.
    s.advance(minutes{3});
    CHECK(s.notified.size() == 1);
    CHECK(counted(rules) == 0);

    // One event gives one alert and one count, so no subscription of the first run is left.
    s.core->inventory.neighborSeen(mac(3), ip("192.168.1.12"), "br-lan");
    s.advance(minutes{2});
    CHECK(s.notified.size() == 2);
    CHECK(counted(rules) == 1);
    CHECK(s.timers.armed() == running);
}

}  // namespace
}  // namespace marmot::test
