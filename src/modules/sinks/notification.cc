#include "modules/sinks/notification.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <variant>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/subject.h"

namespace marmot {

namespace {

/// Tells what a subject is, for people.
struct Describer {
    const Inventory& inventory;  ///< Gives the names of devices.

    std::string operator()(std::monostate /*none*/) const { return ""; }
    std::string operator()(const MacAddr& mac) const {
        const std::string name = inventory.displayName(mac);
        const std::string text = mac.toString();
        return name == text ? text : name + " (" + text + ")";
    }
    std::string operator()(const IpAddr& ip) const { return ip.toString(); }
    std::string operator()(const PortRef& port) const {
        return port.switch_id.empty() ? port.name : port.switch_id + "/" + port.name;
    }
    std::string operator()(const SwitchId& sw) const { return sw.id; }
    std::string operator()(const NetworkName& network) const { return network.name; }
};

/// Tells what a subject is called by the user, or nothing.
struct Namer {
    const Inventory& inventory;  ///< Holds the names of devices.

    std::string operator()(const MacAddr& mac) const {
        const auto annotation = inventory.annotations().find(mac);
        return annotation == inventory.annotations().end() ? "" : annotation->second.name;
    }
    std::string operator()(const IpAddr& /*ip*/) const { return ""; }
    std::string operator()(const auto& other) const {
        const Describer describer{.inventory = inventory};
        return describer(other);
    }
};

/// Returns the wall time of @p time, if the wall time is usable.
std::optional<Clock::WallTime> wallTimeOf(TimePoint time, const Core& core, const Clock& clock) {
    if (!core.wallTimeUsable()) {
        return std::nullopt;
    }
    return clock.toWall(time);
}

/// Returns @p duration as text, in whole seconds below a minute (`12 s`) and else in whole
/// minutes, such as `14 min`, `2 h` or `2 h 5 min`.
std::string durationText(Duration duration) {
    if (duration < std::chrono::minutes{1}) {
        const int64_t seconds = std::max<int64_t>(
            0, std::chrono::duration_cast<std::chrono::seconds>(duration).count());
        return std::to_string(seconds) + " s";
    }
    const int64_t total =
        std::max<int64_t>(0, std::chrono::duration_cast<std::chrono::minutes>(duration).count());
    const int64_t hours = total / 60;
    const int64_t minutes = total % 60;
    if (hours == 0) {
        return std::to_string(minutes) + " min";
    }
    return std::to_string(hours) + " h" +
           (minutes == 0 ? "" : " " + std::to_string(minutes) + " min");
}

/// Returns when the @p event of @p alert happened.
TimePoint eventTime(const Alert& alert, AlertEvent event) {
    switch (event) {
        case AlertEvent::kOpened:
            return alert.first;
        case AlertEvent::kResolved:
            return alert.resolved.value_or(alert.first);
        case AlertEvent::kChanged:
            return alert.last;
    }
    std::unreachable();
}

/// Returns the summary of the resolution of @p alert.
std::string resolutionSummary(const Alert& alert) {
    const std::string lasted = durationText(alert.resolved.value_or(alert.first) - alert.first);
    switch (alert.closure) {
        case Closure::kRecovered:
            return "Resolved after " + lasted;
        case Closure::kIgnored:
            return "Closed by an ignore rule after " + lasted;
        case Closure::kUntracked:
            return "No longer monitored, last state unknown";
        case Closure::kDisregarded:
            return "Disregarded by the operator after " + lasted;
    }
    std::unreachable();
}

/// Returns the title of @p alert. The traffic alerts that have a key per direction name it, so
/// that a message about one of two open incidents says which.
std::string titleOf(const Alert& alert) {
    if (alert.key == "download" || alert.key == "upload") {
        if (alert.type == AlertType::kDeviceTraffic) {
            return "Device " + alert.key + " traffic";
        }
        if (alert.type == AlertType::kWanSaturated) {
            return "WAN " + alert.key + " saturated";
        }
    }
    return std::string(alertTypeInfo(alert.type).title);
}

}  // namespace

std::string describeSubject(const Subject& subject, const Inventory& inventory) {
    return std::visit(Describer{inventory}, subject);
}

Notification minimalOf(const Notification& notification) {
    Notification minimal = notification;
    minimal.subject = notification.subject_name;
    minimal.details.clear();
    if (notification.kind == NotificationKind::kFiring ||
        notification.kind == NotificationKind::kChanged) {
        minimal.summary = notification.title;
    }
    return minimal;
}

Notification makeNotification(const Alert& alert, AlertEvent event, const Core& core,
                              const Clock& clock, const std::string& router) {
    Notification notification;
    notification.title = titleOf(alert);
    if (event == AlertEvent::kResolved) {
        notification.kind = NotificationKind::kResolved;
        notification.summary = resolutionSummary(alert);
    } else {
        notification.kind =
            event == AlertEvent::kChanged ? NotificationKind::kChanged : NotificationKind::kFiring;
        notification.summary = alert.summary.empty() ? notification.title : alert.summary;
        notification.details = alert.details;
    }
    notification.severity = alert.severity;
    notification.peak = alert.peak;
    notification.type = std::string(alertTypeInfo(alert.type).name);
    notification.key = alert.key;
    notification.subject = describeSubject(alert.subject, core.inventory);
    notification.subject_name = std::visit(Namer{core.inventory}, alert.subject);
    notification.time = wallTimeOf(eventTime(alert, event), core, clock);
    notification.router = router;
    return notification;
}

Notification makeTestNotification(const Core& core, const Clock& clock, const std::string& router) {
    Notification notification;
    notification.kind = NotificationKind::kTest;
    notification.title = "Test notification";
    notification.summary = "This is a test message from Marmot.";
    notification.severity = Severity::kInfo;
    notification.peak = Severity::kInfo;
    notification.type = "test";
    notification.time = wallTimeOf(clock.monotonicNow(), core, clock);
    notification.router = router;
    return notification;
}

}  // namespace marmot
