#include "modules/sinks/notification.h"

#include <chrono>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/subject.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"

namespace marmot {
namespace {

using std::chrono::seconds;

/// A Core on manual time with a device that has a DHCP name.
struct Fixture {
    Fixture()
        : core(clock, timers, Limits{.max_devices = 10}, [](const Alert&) {}, test::countingIds()) {
        core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        core.inventory.interfaceState(
            InterfaceState{.network = "lan",
                           .device = "br-lan",
                           .up = true,
                           .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{})},
                           .members = {}});
        core.inventory.leaseSeen(
            mac, LeaseObservation{.ip = IpAddr::parse("192.168.1.9").value_or(IpAddr{}),
                                  .hostname = "phone",
                                  .client_id = "",
                                  .expires = clock.monotonicNow() + std::chrono::hours{1}});
    }

    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core;
    MacAddr mac{.bytes = {0, 0x11, 0x22, 0x33, 0x44, 0x55}};
};

TEST_CASE("the title is the name of the type", "[notification]") {
    CHECK(titleOf(AlertType::kNewDevice) == "New device");
    CHECK(titleOf(AlertType::kIpWithoutLease) == "Ip without lease");
}

TEST_CASE("a subject is described for people", "[notification]") {
    Fixture f;
    CHECK(describeSubject(f.mac, f.core.inventory) == "phone (00:11:22:33:44:55)");
    const MacAddr unknown{.bytes = {0, 0, 0, 0, 0, 7}};
    CHECK(describeSubject(unknown, f.core.inventory) == "00:00:00:00:00:07");
    CHECK(describeSubject(IpAddr::parse("10.0.0.1").value_or(IpAddr{}), f.core.inventory) ==
          "10.0.0.1");
    CHECK(describeSubject(PortRef{.switch_id = "sw1", .name = "Gi1/0/3"}, f.core.inventory) ==
          "sw1/Gi1/0/3");
    CHECK(describeSubject(PortRef{.switch_id = "", .name = "lan1"}, f.core.inventory) == "lan1");
    CHECK(describeSubject(SwitchId{.id = "sw1"}, f.core.inventory) == "sw1");
    CHECK(describeSubject(NetworkName{.name = "wan"}, f.core.inventory) == "wan");
    CHECK(describeSubject(Subject{}, f.core.inventory).empty());
}

TEST_CASE("an alert becomes a notification", "[notification]") {
    Fixture f;
    Alert alert;
    alert.type = AlertType::kNewDevice;
    alert.severity = Severity::kInfo;
    alert.subject = f.mac;
    alert.summary = "New device phone";
    alert.details = {{"ip", "192.168.1.9"}};
    alert.first = f.clock.monotonicNow();

    const Notification before = makeNotification(alert, f.core, f.clock, "router1");
    CHECK(before.kind == NotificationKind::kFiring);
    CHECK(before.title == "New device");
    CHECK(before.summary == "New device phone");
    CHECK(before.type == "new_device");
    CHECK(before.subject == "phone (00:11:22:33:44:55)");
    CHECK(before.details.size() == 1);
    CHECK(before.router == "router1");
    // The wall time is not usable yet.
    CHECK_FALSE(before.time.has_value());

    f.core.onWallTimeUsable();
    f.clock.advance(seconds{30});
    alert.resolved = f.clock.monotonicNow();
    const Notification after = makeNotification(alert, f.core, f.clock, "router1");
    CHECK(after.kind == NotificationKind::kResolved);
    CHECK(after.time == f.clock.wallNow());
}

TEST_CASE("an alert without a summary is named by its title", "[notification]") {
    Fixture f;
    Alert alert;
    alert.type = AlertType::kWanDown;
    alert.severity = Severity::kCritical;
    const Notification notification = makeNotification(alert, f.core, f.clock, "r");
    CHECK(notification.summary == "Wan down");
    CHECK(notification.severity == Severity::kCritical);
}

TEST_CASE("a test message has its own kind", "[notification]") {
    Fixture f;
    f.core.onWallTimeUsable();
    const Notification notification = makeTestNotification(f.core, f.clock, "router1");
    CHECK(notification.kind == NotificationKind::kTest);
    CHECK(notification.time.has_value());
    CHECK(notification.router == "router1");
}

}  // namespace
}  // namespace marmot
