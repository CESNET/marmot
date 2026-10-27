#include "modules/sinks/notification.h"

#include <algorithm>
#include <cctype>
#include <optional>
#include <string>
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

/// Returns the wall time of @p time, if the wall time is usable.
std::optional<Clock::WallTime> wallTimeOf(TimePoint time, const Core& core, const Clock& clock) {
    if (!core.wallTimeUsable()) {
        return std::nullopt;
    }
    return clock.toWall(time);
}

}  // namespace

std::string titleOf(AlertType type) {
    std::string title(alertTypeInfo(type).name);
    std::ranges::replace(title, '_', ' ');
    if (!title.empty()) {
        title[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(title[0])));
    }
    return title;
}

std::string describeSubject(const Subject& subject, const Inventory& inventory) {
    return std::visit(Describer{inventory}, subject);
}

Notification makeNotification(const Alert& alert, const Core& core, const Clock& clock,
                              const std::string& router) {
    Notification notification;
    notification.kind = alert.resolved ? NotificationKind::kResolved : NotificationKind::kFiring;
    notification.title = titleOf(alert.type);
    notification.summary = alert.summary.empty() ? notification.title : alert.summary;
    notification.severity = alert.severity;
    notification.type = std::string(alertTypeInfo(alert.type).name);
    notification.subject = describeSubject(alert.subject, core.inventory);
    notification.details = alert.details;
    notification.time = wallTimeOf(alert.resolved.value_or(alert.first), core, clock);
    notification.router = router;
    return notification;
}

Notification makeTestNotification(const Core& core, const Clock& clock, const std::string& router) {
    Notification notification;
    notification.kind = NotificationKind::kTest;
    notification.title = "Test notification";
    notification.summary = "This is a test message from Marmot.";
    notification.severity = Severity::kInfo;
    notification.type = "test";
    notification.time = wallTimeOf(clock.monotonicNow(), core, clock);
    notification.router = router;
    return notification;
}

}  // namespace marmot
