#include "core/core.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/subject.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/stored_alert.h"

namespace marmot {
namespace {

using std::chrono::hours;
using std::chrono::minutes;
using std::chrono::seconds;
using test::ManualClock;
using test::ManualTimerFactory;

constexpr Duration kDay = hours{24};

MacAddr mac(uint8_t last) { return MacAddr{.bytes = {0, 0, 0, 0, 0, last}}; }

struct Fixture {
    explicit Fixture(size_t max_devices = 100)
        : core(
              clock, timers, Limits{.max_devices = max_devices},
              [this](const Alert& alert) { notified.push_back(alert); }, test::countingIds()) {
        core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        InterfaceState lan{
            .network = "lan", .device = "br-lan", .up = true, .prefixes = {}, .members = {}};
        core.inventory.interfaceState(lan);
    }

    void seen(uint8_t last) {
        core.inventory.neighborSeen(mac(last), IpAddr::parse("192.168.1.10").value_or(IpAddr{}),
                                    "br-lan");
    }

    ManualClock clock;
    ManualTimerFactory timers{clock};
    std::vector<Alert> notified;
    Core core;
};

TEST_CASE("the housekeeping runs every minute and takes devices offline", "[core]") {
    Fixture f;
    std::vector<PresenceChanged> changes;
    const Subscription subscription = f.core.bus.subscribe<PresenceChanged>(
        [&](const PresenceChanged& change) { changes.push_back(change); });
    f.seen(1);
    CHECK(changes.size() == 1);

    f.timers.advance(minutes{9});
    CHECK(changes.size() == 1);
    f.timers.advance(minutes{1});
    REQUIRE(changes.size() == 2);
    CHECK_FALSE(changes[1].online);
}

TEST_CASE("the housekeeping resolves held alerts after the flap window", "[core]") {
    Fixture f;
    f.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    f.core.alerts.set(AlertType::kDeviceGone, mac(1), "", false);

    f.timers.advance(minutes{4});
    CHECK(f.notified.size() == 1);
    f.timers.advance(minutes{2});
    REQUIRE(f.notified.size() == 2);
    CHECK(f.notified[1].resolved.has_value());
}

TEST_CASE("devices are aged out only once the wall time is usable", "[core]") {
    Fixture f;
    f.seen(1);
    f.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);

    f.timers.advance(31 * kDay);
    CHECK_FALSE(f.core.wallTimeUsable());
    CHECK(f.core.inventory.device(mac(1)) != nullptr);

    // Once the wall time is usable, the next housekeeping ages and resolves.
    f.clock.setWallTime(Clock::WallTime{20000 * kDay});
    f.core.onWallTimeUsable();
    f.timers.advance(minutes{1});
    CHECK(f.core.wallTimeUsable());
    CHECK(f.core.inventory.device(mac(1)) == nullptr);
    REQUIRE(f.notified.size() == 2);
    CHECK(f.notified[1].resolved.has_value());
}

TEST_CASE("the first use of the wall time starts the learning once", "[core]") {
    Fixture f;
    CHECK(f.core.learning());
    CHECK_FALSE(f.core.learningStart().has_value());

    const Clock::WallTime first = f.clock.wallNow();
    f.core.onWallTimeUsable();
    CHECK(f.core.learningStart() == first);

    // A sync after a fallback moves the wall time, not the start.
    f.clock.setWallTime(first + hours{3});
    f.core.onWallTimeUsable();
    CHECK(f.core.learningStart() == first);
}

TEST_CASE("a learning start that lies after the wall time is moved back to it", "[core]") {
    Fixture f;
    f.core.restoreLearningStart(f.clock.wallNow() + 5 * kDay);
    f.core.onWallTimeUsable();
    CHECK(f.core.learningStart() == f.clock.wallNow());
    f.core.restoreLearningStart(f.clock.wallNow() + hours{1});
    CHECK(f.core.learningStart() == f.clock.wallNow());
}

TEST_CASE("the learning lasts 24 hours of wall time", "[core]") {
    Fixture f;
    f.core.onWallTimeUsable();
    CHECK(f.core.learning());
    f.clock.advance(Core::kLearningPeriod - seconds{1});
    CHECK(f.core.learning());
    f.clock.advance(seconds{1});
    CHECK_FALSE(f.core.learning());
}

TEST_CASE("a restored learning start is kept and counts as learning until the wall time is usable",
          "[core]") {
    Fixture f;
    f.core.restoreLearningStart(f.clock.wallNow() - 2 * kDay);
    CHECK(f.core.learning());
    f.core.onWallTimeUsable();
    CHECK(f.core.learningStart() == f.clock.wallNow() - 2 * kDay);
    CHECK_FALSE(f.core.learning());
}

TEST_CASE("the hook before the housekeeping runs before the ageing", "[core]") {
    Fixture f;
    f.seen(1);
    f.timers.advance(31 * kDay);
    REQUIRE(f.core.inventory.device(mac(1)) != nullptr);

    f.core.setBeforeHousekeeping([&] { f.core.onWallTimeUsable(); });
    f.timers.advance(minutes{1});
    CHECK(f.core.inventory.device(mac(1)) == nullptr);
}

TEST_CASE("the wall time correction moves loaded times by the change of the offset", "[core]") {
    Fixture f;
    const TimePoint loaded = f.clock.monotonicNow() - hours{2};
    Device old_device(mac(1));
    old_device.first_seen = loaded;
    old_device.last_seen = loaded;
    REQUIRE(f.core.inventory.restoreDevice(old_device));
    f.seen(2);
    const TimePoint fresh = f.clock.monotonicNow();

    const Duration offset_before = f.clock.wallOffset();
    f.clock.setWallTime(f.clock.wallNow() + seconds{5000});
    f.core.onWallTimeUsable();

    CHECK(f.core.wallTimeUsable());
    CHECK(f.core.inventory.device(mac(1))->last_seen ==
          loaded - (f.clock.wallOffset() - offset_before));
    CHECK(f.core.inventory.device(mac(2))->last_seen == fresh);

    // The housekeeping does not correct a second time.
    const TimePoint corrected = f.core.inventory.device(mac(1))->last_seen;
    f.timers.advance(minutes{3});
    CHECK(f.core.inventory.device(mac(1))->last_seen == corrected);

    // A later step of the wall clock corrects by the change since the last correction.
    f.clock.setWallTime(f.clock.wallNow() - seconds{100});
    f.core.onWallTimeUsable();
    CHECK(f.core.inventory.device(mac(1))->last_seen == corrected + seconds{100});
}

TEST_CASE("a sync after the fallback is corrected too", "[core]") {
    Fixture f;
    const TimePoint loaded = f.clock.monotonicNow() - hours{2};
    Device old_device(mac(1));
    old_device.last_seen = loaded;
    REQUIRE(f.core.inventory.restoreDevice(old_device));

    // The fallback decides the unsynced wall time is usable: nothing moved yet.
    f.core.onWallTimeUsable();
    CHECK(f.core.wallTimeUsable());
    CHECK(f.core.inventory.device(mac(1))->last_seen == loaded);

    // The real sync arrives later and is applied once.
    const Duration offset_before = f.clock.wallOffset();
    f.clock.setWallTime(f.clock.wallNow() + seconds{5000});
    const Duration step = f.clock.wallOffset() - offset_before;
    f.core.onWallTimeUsable();
    CHECK(f.core.inventory.device(mac(1))->last_seen == loaded - step);
    f.timers.advance(minutes{3});
    CHECK(f.core.inventory.device(mac(1))->last_seen == loaded - step);
}

TEST_CASE("the first correction counts from the load offset", "[core]") {
    Fixture f;
    const TimePoint loaded = f.clock.monotonicNow() - hours{1};
    // The state was loaded with an offset that is 1000 s ahead of the clock.
    const Duration load_offset = f.clock.wallOffset() + seconds{1000};
    f.core.setLoadOffset(load_offset);
    Device old_device(mac(1));
    old_device.last_seen = loaded;
    REQUIRE(f.core.inventory.restoreDevice(old_device));

    f.clock.setWallTime(f.clock.wallNow() + seconds{1500});
    f.core.onWallTimeUsable();

    CHECK(f.core.inventory.device(mac(1))->last_seen == loaded - seconds{500});
}

TEST_CASE("forgetting a device resolves the alerts about it and notifies", "[core]") {
    Fixture f;
    f.seen(1);
    f.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    f.core.alerts.set(AlertType::kDeviceGone, mac(2), "", true);
    f.notified.clear();

    CHECK(f.core.inventory.forgetDevice(mac(1)));

    CHECK(f.core.inventory.device(mac(1)) == nullptr);
    REQUIRE(f.notified.size() == 1);
    CHECK(f.notified[0].subject == Subject{mac(1)});
    CHECK(f.notified[0].resolved.has_value());
}

TEST_CASE("forgetting an address without a device still resolves the alerts about it", "[core]") {
    Fixture f;
    // An annotation without a device, and an address that is not known at all.
    REQUIRE(f.core.inventory.annotate(
        mac(1), UserAnnotation{.name = "x", .important = false, .description = ""}));
    f.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    f.core.alerts.set(AlertType::kDeviceGone, mac(2), "", true);
    f.notified.clear();

    CHECK(f.core.inventory.forgetDevice(mac(1)));
    CHECK_FALSE(f.core.inventory.forgetDevice(mac(2)));

    REQUIRE(f.notified.size() == 2);
    CHECK(f.notified[0].resolved.has_value());
    CHECK(f.notified[1].resolved.has_value());
    CHECK_FALSE(isOpen(test::storedAlert(f.core.alerts, 1)));
    CHECK_FALSE(isOpen(test::storedAlert(f.core.alerts, 2)));
}

TEST_CASE("removing a switch resolves the alerts about it and its ports", "[core]") {
    Fixture f;
    const PortRef port{.switch_id = "sw1", .name = "Gi1/0/1"};
    const PortRef other{.switch_id = "sw2", .name = "Gi1/0/1"};
    const LinkState link{.carrier = false, .speed_mbps = 0, .duplex = Duplex::kUnknown};
    f.core.inventory.switchState(Switch{.id = "sw1", .addr = IpAddr{}, .sys_name = "core"});
    f.core.inventory.portState(port, link, Counters64{});
    f.core.alerts.set(AlertType::kSwitchUnreachable, SwitchId{.id = "sw1"}, "", true);
    f.core.alerts.set(AlertType::kPortDown, port, "", true);
    f.core.alerts.set(AlertType::kPortDown, other, "", true);
    f.notified.clear();

    f.core.inventory.switchRemoved(SwitchId{.id = "sw1"});

    CHECK(f.core.inventory.switches().empty());
    CHECK(f.core.inventory.ports().size() == 0);
    CHECK(f.notified.size() == 2);
    CHECK(isOpen(test::storedAlert(f.core.alerts, 3)));
}

TEST_CASE("evicting a device for a new one resolves the alerts about it and notifies", "[core]") {
    Fixture f(1);
    f.seen(1);
    f.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    f.timers.advance(minutes{11});
    f.notified.clear();

    f.seen(2);

    CHECK(f.core.inventory.device(mac(1)) == nullptr);
    REQUIRE(f.notified.size() == 1);
    CHECK(f.notified[0].subject == Subject{mac(1)});
    CHECK(f.notified[0].resolved.has_value());
}

TEST_CASE("evicting a port for a new one resolves the alerts about it and notifies", "[core]") {
    Fixture f;
    const LinkState link{.carrier = false, .speed_mbps = 0, .duplex = Duplex::kUnknown};
    const PortRef first{.switch_id = "", .name = "p0"};
    for (size_t i = 0; i <= Inventory::kMaxPorts; ++i) {
        f.clock.advance(seconds{1});
        if (i == 1) {
            f.core.alerts.set(AlertType::kPortDown, first, "", true);
            f.notified.clear();
        }
        f.core.inventory.portState(PortRef{.switch_id = "", .name = "p" + std::to_string(i)}, link,
                                   Counters64{});
    }

    CHECK(f.core.inventory.ports().find(first) == nullptr);
    REQUIRE(f.notified.size() == 1);
    CHECK(f.notified[0].subject == Subject{first});
    CHECK(f.notified[0].resolved.has_value());
}

TEST_CASE("evicting an interface for a new one resolves the alerts about it and notifies",
          "[core]") {
    Fixture f;
    const NetworkName oldest{.name = "n0"};
    for (size_t i = 0; i < Inventory::kMaxInterfaces; ++i) {
        f.clock.advance(seconds{1});
        f.core.inventory.interfaceState(InterfaceState{.network = "n" + std::to_string(i),
                                                       .device = "",
                                                       .up = true,
                                                       .prefixes = {},
                                                       .members = {}});
        if (i == 0) {
            f.core.alerts.set(AlertType::kWanDown, oldest, "", true);
            f.notified.clear();
        }
    }

    CHECK(f.core.inventory.interfaces().find("n0") == nullptr);
    REQUIRE(f.notified.size() == 1);
    CHECK(f.notified[0].subject == Subject{oldest});
    CHECK(f.notified[0].resolved.has_value());
}

}  // namespace
}  // namespace marmot
