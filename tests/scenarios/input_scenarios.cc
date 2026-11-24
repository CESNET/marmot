#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <utility>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/core.h"
#include "core/events.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/subject.h"
#include "modules/analyzers/inventory_rules.h"
#include "modules/analyzers/link_rules.h"
#include "modules/analyzers/load_rules.h"
#include "modules/analyzers/resource_rules.h"
#include "tests/scenarios/scenario.h"

namespace marmot::test {
namespace {

using std::chrono::minutes;

/// Bytes per second of a link of one megabit per second.
constexpr double kMbit = 125000;

/// A module context on a scenario.
struct ScenarioContext : Context {
    /// Makes the context of @p scenario with the settings @p settings.
    ScenarioContext(Scenario& scenario, ModuleConfig settings)
        : Context{.core = *scenario.core,
                  .timers = scenario.timers,
                  .clock = scenario.clock,
                  .config = std::move(settings)} {}
};

/// The analyzers that decide on the inputs, running on the Core of a scenario, with a WAN of
/// 100 Mbit/s down and a device that is alerted from 100 Mbit/s down.
struct Rules {
    /// Starts the analyzers on the current Core of @p scenario.
    explicit Rules(Scenario& scenario)
        : links_context(scenario, ModuleConfig{}),
          load_context(scenario, ModuleConfig{.options = {{"wan_download_mbps", {"100"}},
                                                          {"device_download_info_mbps", {"100"}}}}),
          inventory_context(scenario, ModuleConfig{}),
          resource_context(scenario, ModuleConfig{}) {
        REQUIRE(links.start(links_context).has_value());
        REQUIRE(load.start(load_context).has_value());
        REQUIRE(inventory.start(inventory_context).has_value());
        REQUIRE(resource.start(resource_context).has_value());
    }

    ScenarioContext links_context;      ///< For `link_rules`.
    ScenarioContext load_context;       ///< For `load_rules`.
    ScenarioContext inventory_context;  ///< For `inventory_rules`.
    ScenarioContext resource_context;   ///< For `resource_rules`.
    LinkRules links;                    ///< Port, speed and WAN rules, and the moves of devices.
    LoadRules load;                     ///< The saturation of the WAN.
    InventoryRules inventory;           ///< The addresses without a lease.
    ResourceRules resource;             ///< The load of the router.
};

constexpr LinkState kUp1000{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull};
constexpr LinkState kUp100{.carrier = true, .speed_mbps = 100, .duplex = Duplex::kFull};
constexpr LinkState kDown{.carrier = false, .speed_mbps = 0, .duplex = Duplex::kUnknown};

/// Reports the link of @p port.
void report(Scenario& s, const PortRef& port, const LinkState& link) {
    s.core->inventory.portState(port, link, Counters64{});
}

/// Returns how many alerts of @p type are open.
size_t openCount(const Scenario& s, AlertType type) {
    size_t count = 0;
    s.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if (alert.type == type && isOpen(alert)) {
            ++count;
        }
    });
    return count;
}

/// Returns whether an alert of @p type about @p subject is open.
bool isOpenFor(const Scenario& s, AlertType type, const Subject& subject) {
    bool open = false;
    s.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        open = open || (alert.type == type && alert.subject == subject && isOpen(alert));
    });
    return open;
}

/// Returns how many alerts of @p type closed as untracked.
size_t untrackedCount(const Scenario& s, AlertType type) {
    size_t count = 0;
    s.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if (alert.type == type && alert.resolved && alert.closure == Closure::kUntracked) {
            ++count;
        }
    });
    return count;
}

/// Returns how many alerts of @p type were handed to the sinks.
size_t sentCount(const Scenario& s, AlertType type) {
    size_t count = 0;
    for (const Alert& alert : s.notified) {
        count += alert.type == type ? 1 : 0;
    }
    return count;
}

/// Publishes a WanSample of @p rx Mbit/s download every 10 seconds for @p minutes_count minutes.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void dumps(Scenario& s, double rx, int minutes_count) {
    for (int i = 0; i < minutes_count * 6; ++i) {
        s.core->bus.publish(WanSample{.rx_bytes_per_s = rx * kMbit, .tx_bytes_per_s = 0});
        s.advance(std::chrono::seconds{10});
    }
}

TEST_CASE("releasing the router links closes the router port alerts and no others", "[input]") {
    Scenario s;
    Rules rules(s);
    report(s, routerPort("lan1"), kUp1000);
    report(s, routerPort("lan1"), kDown);
    report(s, routerPort("lan2"), kUp1000);
    report(s, routerPort("lan2"), kUp100);
    report(s, switchPort("Gi1/0/1"), kUp1000);
    report(s, switchPort("Gi1/0/1"), kDown);
    REQUIRE(openCount(s, AlertType::kPortDown) == 2);
    REQUIRE(openCount(s, AlertType::kSpeedChanged) == 1);

    s.core->setInputAvailable(Input::kRouterLinks, false);
    CHECK_FALSE(isOpenFor(s, AlertType::kPortDown, routerPort("lan1")));
    CHECK_FALSE(isOpenFor(s, AlertType::kSpeedChanged, routerPort("lan2")));
    CHECK(isOpenFor(s, AlertType::kPortDown, switchPort("Gi1/0/1")));
    CHECK(untrackedCount(s, AlertType::kPortDown) == 1);
    CHECK(untrackedCount(s, AlertType::kSpeedChanged) == 1);

    // The rules do not report the stale state again, and a second release changes nothing.
    const size_t notified = s.notified.size();
    s.advance(minutes{10});
    s.core->setInputAvailable(Input::kRouterLinks, false);
    CHECK(openCount(s, AlertType::kPortDown) == 1);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
    CHECK(s.notified.size() == notified);
}

TEST_CASE("a release and a return before the next tick reports nothing stale", "[input]") {
    Scenario s;
    Rules rules(s);
    report(s, routerPort("lan1"), kUp1000);
    report(s, routerPort("lan1"), kDown);
    report(s, routerPort("lan2"), kUp1000);
    REQUIRE(openCount(s, AlertType::kPortDown) == 1);

    s.core->setInputAvailable(Input::kRouterLinks, false);
    s.core->setInputAvailable(Input::kRouterLinks, true);
    s.advance(minutes{10});
    CHECK(openCount(s, AlertType::kPortDown) == 0);
    CHECK(sentCount(s, AlertType::kPortDown) == 2);

    // The first fresh reading is the baseline, whatever the speed was before.
    report(s, routerPort("lan2"), kUp100);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
    report(s, routerPort("lan2"), kUp1000);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
}

/// Counters with @p errors errors in @p packets packets.
Counters64 counters(uint64_t errors, uint64_t packets) {
    return Counters64{.rx_bytes = 0,
                      .tx_bytes = 0,
                      .rx_packets = packets,
                      .tx_packets = 0,
                      .rx_errors = errors,
                      .tx_errors = 0};
}

/// Reports @p count minutes of 20 errors in 1000 packets on lan1, continuing the counters of
/// @p total.
void errorMinutes(Scenario& s, int count, uint64_t& total) {
    for (int i = 0; i < count; ++i) {
        ++total;
        s.core->inventory.portState(routerPort("lan1"), kUp1000,
                                    counters(20 * total, 1000 * total));
        s.advance(minutes{1});
    }
}

TEST_CASE("an error rate that was open before a release needs a new hold", "[input]") {
    Scenario s;
    Rules rules(s);
    uint64_t total = 0;
    errorMinutes(s, 18, total);
    REQUIRE(openCount(s, AlertType::kErrorRate) == 1);

    s.core->setInputAvailable(Input::kRouterLinks, false);
    s.core->setInputAvailable(Input::kRouterLinks, true);
    CHECK(untrackedCount(s, AlertType::kErrorRate) == 1);
    errorMinutes(s, 10, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 0);
    errorMinutes(s, 10, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 1);
}

TEST_CASE("rules that start after a release take no baseline from the saved link log", "[input]") {
    Scenario s;
    {
        Rules rules(s);
        report(s, routerPort("lan2"), kUp1000);
        s.core->setInputAvailable(Input::kRouterLinks, false);
    }
    // The rules start again with the input still released, as at the start of the daemon.
    Rules rules(s);
    s.core->setInputAvailable(Input::kRouterLinks, true);
    report(s, routerPort("lan2"), kUp100);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
    report(s, routerPort("lan2"), kUp1000);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
}

TEST_CASE("releasing the router links makes their live state unknown and keeps the history",
          "[input]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    report(s, routerPort("lan1"), kUp1000);
    report(s, switchPort("Gi1/0/1"), kUp1000);
    s.core->setInputAvailable(Input::kRouterLinks, false);

    CHECK_FALSE(inventory.ports().find(routerPort("lan1"))->link.current().has_value());
    CHECK(inventory.ports().find(routerPort("lan1"))->link.size() == 1);
    CHECK(inventory.ports().find(switchPort("Gi1/0/1"))->link.current().has_value());
    const Interface* lan = inventory.interfaces().find("lan");
    REQUIRE(lan != nullptr);
    CHECK_FALSE(lan->up.current().has_value());
    CHECK_FALSE(inventory.inputAvailable(Input::kRouterLinks));
    CHECK(inventory.inputAvailable(Input::kSwitchLinks));
}

TEST_CASE("a WAN that stays saturated across a release needs a new full hold", "[input]") {
    Scenario s;
    Rules rules(s);
    dumps(s, 96, 16);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);

    s.core->setInputAvailable(Input::kRouterLinks, false);
    s.core->setInputAvailable(Input::kRouterLinks, true);
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    CHECK(untrackedCount(s, AlertType::kWanSaturated) == 1);

    dumps(s, 96, 14);
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    dumps(s, 96, 2);
    CHECK(openCount(s, AlertType::kWanSaturated) == 1);
    CHECK(sentCount(s, AlertType::kWanSaturated) == 3);
}

TEST_CASE("releasing the router links closes wan_down and the WAN stays quiet", "[input]") {
    Scenario s;
    Rules rules(s);
    s.core->inventory.interfaceState(InterfaceState{
        .network = "wan", .device = "eth1", .up = false, .prefixes = {}, .members = {}});
    REQUIRE(openCount(s, AlertType::kWanDown) == 1);

    s.core->setInputAvailable(Input::kRouterLinks, false);
    CHECK(untrackedCount(s, AlertType::kWanDown) == 1);
    s.advance(minutes{10});
    CHECK(openCount(s, AlertType::kWanDown) == 0);
}

TEST_CASE("releasing the switch links closes the switch port alerts and no others", "[input]") {
    Scenario s;
    Rules rules(s);
    report(s, routerPort("lan1"), kUp1000);
    report(s, routerPort("lan1"), kDown);
    report(s, switchPort("Gi1/0/1"), kUp1000);
    report(s, switchPort("Gi1/0/1"), kDown);
    s.core->inventory.fdbEntry(mac(2), switchPort("Gi1/0/1"));

    s.core->setInputAvailable(Input::kSwitchLinks, false);
    CHECK(isOpenFor(s, AlertType::kPortDown, routerPort("lan1")));
    CHECK_FALSE(isOpenFor(s, AlertType::kPortDown, switchPort("Gi1/0/1")));
    CHECK(untrackedCount(s, AlertType::kPortDown) == 1);
    CHECK_FALSE(s.core->inventory.device(mac(2))->attached.current().has_value());
    s.advance(minutes{10});
    CHECK(openCount(s, AlertType::kPortDown) == 1);
}

TEST_CASE("a device that falls back to the router port and returns has not moved", "[input]") {
    Scenario s;
    Rules rules(s);
    report(s, routerPort("lan1"), kUp1000);
    report(s, switchPort("Gi1/0/3"), kUp1000);
    s.core->inventory.fdbEntry(mac(2), switchPort("Gi1/0/3"));
    s.events->clear();

    s.core->setInputAvailable(Input::kSwitchLinks, false);
    // Recorded at once, the hold of the switch port does not apply without the switch.
    s.core->inventory.fdbEntry(mac(2), routerPort("lan1"));
    REQUIRE(s.events->attachment.size() == 1);
    CHECK_FALSE(s.events->attachment[0].before.has_value());

    s.core->setInputAvailable(Input::kSwitchLinks, true);
    s.core->inventory.fdbEntry(mac(2), switchPort("Gi1/0/3"));
    REQUIRE(s.events->attachment.size() == 2);
    CHECK_FALSE(s.events->attachment[1].before.has_value());
    CHECK(sentCount(s, AlertType::kDeviceMoved) == 0);

    // The mark is used up, so a later real move alerts.
    s.advance(minutes{6});
    s.core->inventory.fdbEntry(mac(2), routerPort("lan1"));
    CHECK(sentCount(s, AlertType::kDeviceMoved) == 1);
}

TEST_CASE("a device on a router port keeps alerting when it moves", "[input]") {
    Scenario s;
    Rules rules(s);
    report(s, routerPort("lan1"), kUp1000);
    report(s, routerPort("lan2"), kUp1000);
    s.core->setInputAvailable(Input::kSwitchLinks, false);
    s.core->inventory.fdbEntry(mac(2), routerPort("lan1"));
    s.core->inventory.fdbEntry(mac(2), routerPort("lan2"));
    CHECK(sentCount(s, AlertType::kDeviceMoved) == 1);
}

/// Keeps the device 2 online at 192.168.1.11 for @p count minutes.
void keepOnline(Scenario& s, int count) {
    for (int i = 0; i < count; ++i) {
        s.advance(minutes{1});
        s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    }
}

TEST_CASE("releasing the leases closes ip_without_lease only and raises none meanwhile",
          "[input]") {
    Scenario s;
    Rules rules(s);
    s.core->onWallTimeUsable();
    report(s, routerPort("lan1"), kUp1000);
    report(s, routerPort("lan1"), kDown);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    keepOnline(s, 32);
    REQUIRE(openCount(s, AlertType::kIpWithoutLease) == 1);

    s.core->setInputAvailable(Input::kLeases, false);
    CHECK(untrackedCount(s, AlertType::kIpWithoutLease) == 1);
    CHECK(openCount(s, AlertType::kPortDown) == 1);
    keepOnline(s, 40);
    CHECK(openCount(s, AlertType::kIpWithoutLease) == 0);

    // With the leases back the address is judged again, from a new grace time.
    s.core->setInputAvailable(Input::kLeases, true);
    keepOnline(s, 32);
    CHECK(openCount(s, AlertType::kIpWithoutLease) == 1);
}

TEST_CASE("releasing the leases forgets the lease of every device", "[input]") {
    Scenario s;
    s.core->inventory.leaseSeen(
        mac(2), LeaseObservation{.ip = ip("192.168.1.11"),
                                 .hostname = "",
                                 .client_id = "",
                                 .expires = s.clock.monotonicNow() + std::chrono::hours{1}});
    REQUIRE(s.core->inventory.device(mac(2))->lease.has_value());
    s.core->setInputAvailable(Input::kLeases, false);
    CHECK_FALSE(s.core->inventory.device(mac(2))->lease.has_value());
    CHECK(s.core->inventory.device(mac(2))->leases.size() == 1);
}

/// An input that carries samples, the alert that the samples raise and what feeds them.
struct SampleInput {
    Input input;     ///< The input.
    AlertType type;  ///< The type that its samples raise.
    int interval_s;  ///< The seconds between two samples.
    /// Publishes one sample that qualifies.
    void (*publish)(Scenario& s);
};

/// Publishes a CPU load of 100 %.
void publishSystem(Scenario& s) { s.core->bus.publish(SystemSample{.cpu_percent = 100.0}); }

/// Publishes a device that downloads 200 Mbit/s.
void publishTraffic(Scenario& s) {
    s.core->bus.publish(TrafficSample{
        .devices = {DeviceRate{.mac = mac(2), .rx_bytes_per_s = 200 * kMbit, .tx_bytes_per_s = 0}},
        .seconds = 60.0});
}

/// Publishes a radio whose channel is always busy.
void publishRadio(Scenario& s) {
    s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = 100.0});
}

constexpr std::array<SampleInput, 3> kSampleInputs = {
    SampleInput{.input = Input::kSystemSamples,
                .type = AlertType::kCpuHigh,
                .interval_s = 10,
                .publish = publishSystem},
    SampleInput{.input = Input::kTrafficSamples,
                .type = AlertType::kDeviceTraffic,
                .interval_s = 60,
                .publish = publishTraffic},
    SampleInput{.input = Input::kRadioSamples,
                .type = AlertType::kWifiChannelOverloaded,
                .interval_s = 10,
                .publish = publishRadio}};

/// Publishes the samples of @p source for @p minutes_count minutes.
void samples(Scenario& s, const SampleInput& source, int minutes_count) {
    for (int i = 0; i < minutes_count * 60 / source.interval_s; ++i) {
        source.publish(s);
        s.advance(std::chrono::seconds{source.interval_s});
    }
}

/// Checks that an alert of @p source that was open at a restart is closed once at a start
/// without it.
void checkRestoredAlertClosed(const SampleInput& source) {
    Scenario s;
    {
        Rules rules(s);
        samples(s, source, 16);
        REQUIRE(openCount(s, source.type) == 1);
    }
    s.restart();
    REQUIRE(openCount(s, source.type) == 1);

    // The daemon starts without the source.
    s.core->setInputAvailable(source.input, false);
    CHECK(openCount(s, source.type) == 0);
    CHECK(untrackedCount(s, source.type) == 1);
    CHECK(sentCount(s, source.type) == 1);
}

TEST_CASE("an alert of a sample input that was open at a restart is closed once without the source",
          "[input]") {
    for (const SampleInput& source : kSampleInputs) {
        checkRestoredAlertClosed(source);
    }
}

/// Checks that turning @p source off closes its open alert once.
void checkReloadWithoutSource(const SampleInput& source) {
    Scenario s;
    Rules rules(s);
    samples(s, source, 16);
    REQUIRE(openCount(s, source.type) == 1);

    s.core->setInputAvailable(source.input, false);
    CHECK(untrackedCount(s, source.type) == 1);
    s.advance(minutes{10});
    s.core->setInputAvailable(source.input, false);
    CHECK(openCount(s, source.type) == 0);
    CHECK(sentCount(s, source.type) == 2);
}

TEST_CASE("a reload that turns a sample source off closes its open alert once", "[input]") {
    for (const SampleInput& source : kSampleInputs) {
        checkReloadWithoutSource(source);
    }
}

/// Checks that @p source needs a full hold on fresh samples after it was off and on again.
void checkOffAndOn(const SampleInput& source) {
    Scenario s;
    Rules rules(s);
    samples(s, source, 16);
    REQUIRE(openCount(s, source.type) == 1);

    s.core->setInputAvailable(source.input, false);
    s.core->setInputAvailable(source.input, true);
    CHECK(untrackedCount(s, source.type) == 1);

    samples(s, source, 14);
    CHECK(openCount(s, source.type) == 0);
    samples(s, source, 2);
    CHECK(openCount(s, source.type) == 1);
    CHECK(sentCount(s, source.type) == 3);
}

TEST_CASE("a sample source that is off and on again needs a full hold on fresh samples",
          "[input]") {
    for (const SampleInput& source : kSampleInputs) {
        checkOffAndOn(source);
    }
}

/// Checks that the release of any other input leaves the alert of @p source open.
void checkOtherRelease(const SampleInput& source) {
    Scenario s;
    Rules rules(s);
    samples(s, source, 16);
    REQUIRE(openCount(s, source.type) == 1);

    for (const Input input : kAllInputs) {
        if (input != source.input) {
            s.core->setInputAvailable(input, false);
        }
    }
    CHECK(openCount(s, source.type) == 1);
    CHECK(untrackedCount(s, source.type) == 0);
    // The hold state is kept, so the next sample goes on with the run.
    samples(s, source, 1);
    CHECK(openCount(s, source.type) == 1);
}

TEST_CASE("the release of another input leaves the alerts of the samples open", "[input]") {
    for (const SampleInput& source : kSampleInputs) {
        checkOtherRelease(source);
    }
}

}  // namespace
}  // namespace marmot::test
