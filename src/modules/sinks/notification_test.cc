#include "modules/sinks/notification.h"

#include <chrono>
#include <optional>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/subject.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"

namespace marmot {
namespace {

using std::chrono::minutes;
using std::chrono::seconds;

/// A Core on manual time with a device that has a DHCP name.
struct Fixture {
    Fixture()
        : core(
              clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()) {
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

TEST_CASE("the subject name is only what the user named", "[notification]") {
    Fixture f;
    Alert alert;
    alert.type = AlertType::kNewDevice;
    alert.subject = f.mac;
    // The DHCP name came from the network, so it is no name of the user.
    CHECK(makeNotification(alert, AlertEvent::kOpened, f.core, f.clock, "r").subject_name.empty());
    UserAnnotation annotation;
    annotation.name = "Office printer";
    REQUIRE(f.core.inventory.annotate(f.mac, annotation));
    CHECK(makeNotification(alert, AlertEvent::kOpened, f.core, f.clock, "r").subject_name ==
          "Office printer");
    alert.subject = IpAddr::parse("192.168.1.9").value_or(IpAddr{});
    CHECK(makeNotification(alert, AlertEvent::kOpened, f.core, f.clock, "r").subject_name.empty());
    alert.subject = PortRef{.switch_id = "", .name = "lan1"};
    CHECK(makeNotification(alert, AlertEvent::kOpened, f.core, f.clock, "r").subject_name ==
          "lan1");
    alert.subject = Subject{};
    CHECK(makeNotification(alert, AlertEvent::kOpened, f.core, f.clock, "r").subject_name.empty());
}

TEST_CASE("a minimal notification keeps nothing that the network told", "[notification]") {
    Notification full{.kind = NotificationKind::kFiring,
                      .title = "New device",
                      .summary = "New device 192.168.1.9 (phone)",
                      .severity = Severity::kWarning,
                      .peak = Severity::kCritical,
                      .type = "new_device",
                      .key = "",
                      .subject = "phone (00:11:22:33:44:55)",
                      .subject_name = "Office printer",
                      .details = {{"ip", "192.168.1.9"}},
                      .time = std::nullopt,
                      .router = "router1"};
    const Notification minimal = minimalOf(full);
    CHECK(minimal.summary == "New device");
    CHECK(minimal.subject == "Office printer");
    CHECK(minimal.details.empty());
    CHECK(minimal.severity == Severity::kWarning);
    CHECK(minimal.peak == Severity::kCritical);
    CHECK(minimal.router == "router1");

    full.kind = NotificationKind::kChanged;
    CHECK(minimalOf(full).summary == "New device");
    full.kind = NotificationKind::kResolved;
    full.summary = "Resolved after 14 min";
    CHECK(minimalOf(full).summary == "Resolved after 14 min");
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

    const Notification before =
        makeNotification(alert, AlertEvent::kOpened, f.core, f.clock, "router1");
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
    const Notification after =
        makeNotification(alert, AlertEvent::kResolved, f.core, f.clock, "router1");
    CHECK(after.kind == NotificationKind::kResolved);
    CHECK(after.time == f.clock.wallNow());
}

/// Returns the resolution of a CPU alert that opened at the start and was resolved after
/// @p lasted, closed as @p closure.
Notification resolutionOf(Fixture& f, Duration lasted, Closure closure) {
    Alert alert;
    alert.type = AlertType::kCpuHigh;
    alert.summary = "CPU load is 99 %";
    alert.details = {{"load", "99"}};
    alert.first = f.clock.monotonicNow();
    alert.resolved = alert.first + lasted;
    alert.closure = closure;
    return makeNotification(alert, AlertEvent::kResolved, f.core, f.clock, "r");
}

TEST_CASE("a resolution says how the alert closed and drops the old details", "[notification]") {
    Fixture f;
    const Notification recovered = resolutionOf(f, seconds{(14 * 60) + 59}, Closure::kRecovered);
    CHECK(recovered.kind == NotificationKind::kResolved);
    CHECK(recovered.title == "High CPU load");
    CHECK(recovered.summary == "Resolved after 14 min");
    CHECK(recovered.details.empty());
    CHECK(resolutionOf(f, minutes{14}, Closure::kIgnored).summary ==
          "Closed by an ignore rule after 14 min");
    CHECK(resolutionOf(f, minutes{14}, Closure::kUntracked).summary ==
          "No longer monitored, last state unknown");
    CHECK(resolutionOf(f, minutes{14}, Closure::kDisregarded).summary ==
          "Disregarded by the operator after 14 min");
}

TEST_CASE("the duration of a resolution is in seconds below a minute, else in minutes and hours",
          "[notification]") {
    Fixture f;
    CHECK(resolutionOf(f, minutes{75}, Closure::kRecovered).summary == "Resolved after 1 h 15 min");
    CHECK(resolutionOf(f, minutes{120}, Closure::kRecovered).summary == "Resolved after 2 h");
    CHECK(resolutionOf(f, seconds{20}, Closure::kRecovered).summary == "Resolved after 20 s");
    CHECK(resolutionOf(f, seconds{0}, Closure::kRecovered).summary == "Resolved after 0 s");
    CHECK(resolutionOf(f, seconds{60}, Closure::kRecovered).summary == "Resolved after 1 min");
}

TEST_CASE("a change carries the new text and the peak", "[notification]") {
    Fixture f;
    Alert alert;
    alert.type = AlertType::kDeviceTraffic;
    alert.severity = Severity::kWarning;
    alert.peak = Severity::kCritical;
    alert.summary = "phone downloads at 60 Mbit/s";
    alert.details = {{"rate", "60"}};
    alert.first = f.clock.monotonicNow();
    f.clock.advance(seconds{30});
    alert.last = f.clock.monotonicNow();
    f.core.onWallTimeUsable();

    const Notification changed =
        makeNotification(alert, AlertEvent::kChanged, f.core, f.clock, "r");

    CHECK(changed.kind == NotificationKind::kChanged);
    CHECK(changed.summary == "phone downloads at 60 Mbit/s");
    CHECK(changed.details.size() == 1);
    CHECK(changed.severity == Severity::kWarning);
    CHECK(changed.peak == Severity::kCritical);
    CHECK(changed.time == f.clock.wallNow());
}

/// Returns the notification of an alert of @p type with the key @p key for @p event.
Notification trafficNotification(Fixture& f, AlertType type, const char* key, AlertEvent event) {
    Alert alert;
    alert.type = type;
    alert.key = key;
    alert.severity = Severity::kWarning;
    alert.summary = "phone uploading over 60 Mbit/s for 15 min";
    alert.first = f.clock.monotonicNow();
    return makeNotification(alert, event, f.core, f.clock, "r");
}

TEST_CASE("a traffic alert names its direction in the title", "[notification]") {
    Fixture f;
    const auto title_of = [&](AlertType type, const char* key, AlertEvent event) {
        return trafficNotification(f, type, key, event).title;
    };
    CHECK(title_of(AlertType::kDeviceTraffic, "download", AlertEvent::kOpened) ==
          "Device download traffic");
    CHECK(title_of(AlertType::kDeviceTraffic, "upload", AlertEvent::kChanged) ==
          "Device upload traffic");
    CHECK(title_of(AlertType::kWanSaturated, "download", AlertEvent::kOpened) ==
          "WAN download saturated");
    CHECK(title_of(AlertType::kWanSaturated, "upload", AlertEvent::kChanged) ==
          "WAN upload saturated");
    // Other keys and other types keep the title of the type.
    CHECK(title_of(AlertType::kDeviceTraffic, "", AlertEvent::kOpened) == "Device traffic");
    CHECK(title_of(AlertType::kWanSaturated, "", AlertEvent::kOpened) == "WAN saturated");
    CHECK(title_of(AlertType::kCpuHigh, "upload", AlertEvent::kOpened) == "High CPU load");
}

TEST_CASE("a notification carries the key of its alert", "[notification]") {
    Fixture f;
    CHECK(trafficNotification(f, AlertType::kDeviceTraffic, "upload", AlertEvent::kResolved).key ==
          "upload");
    CHECK(trafficNotification(f, AlertType::kCpuHigh, "", AlertEvent::kOpened).key.empty());
}

TEST_CASE("the title with the direction is the summary of a minimal message and of a resolution",
          "[notification]") {
    Fixture f;
    const Notification firing =
        trafficNotification(f, AlertType::kDeviceTraffic, "upload", AlertEvent::kOpened);
    CHECK(minimalOf(firing).summary == "Device upload traffic");
    const Notification resolved =
        trafficNotification(f, AlertType::kWanSaturated, "download", AlertEvent::kResolved);
    CHECK(resolved.kind == NotificationKind::kResolved);
    CHECK(resolved.title == "WAN download saturated");
}

TEST_CASE("an alert without a summary is named by its title", "[notification]") {
    Fixture f;
    Alert alert;
    alert.type = AlertType::kWanDown;
    alert.severity = Severity::kCritical;
    const Notification notification =
        makeNotification(alert, AlertEvent::kOpened, f.core, f.clock, "r");
    CHECK(notification.summary == "WAN down");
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
