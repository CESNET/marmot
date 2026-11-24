#include "modules/analyzers/device_moved_rule.h"

#include <string>
#include <utility>

#include "core/alert_manager.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/module.h"
#include "modules/analyzers/port_text.h"
#include "modules/analyzers/rule.h"

namespace marmot {

DeviceMovedRule::DeviceMovedRule(Context& context, ModuleStatus& status) : Rule(context, status) {
    attachment_changed_ = context.core.bus.subscribe<AttachmentChanged>(
        [this](const AttachmentChanged& change) { onAttachmentChanged(change); });
}

void DeviceMovedRule::onAttachmentChanged(const AttachmentChanged& change) {
    const Inventory& inventory = context().core.inventory;
    // Only wired ports count, the access points of Wi-Fi are no ports of the Inventory.
    if (!change.before || *change.before == change.after ||
        inventory.ports().find(*change.before) == nullptr ||
        inventory.ports().find(change.after) == nullptr) {
        return;
    }
    const std::string mac = change.mac.toString();
    const std::string device = inventory.displayName(change.mac);
    Details details = {
        {"mac", mac}, {"from", portText(*change.before)}, {"to", portText(change.after)}};
    context().core.alerts.fire(
        kType, change.mac, "",
        device + " moved from " + portText(*change.before) + " to " + portText(change.after),
        std::move(details));
    countAlert(context().clock.monotonicNow());
}

}  // namespace marmot
