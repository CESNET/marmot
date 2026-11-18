#include "modules/analyzers/device_moved_rule.h"

#include <string>
#include <utility>

#include "core/alert_manager.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/port_text.h"
#include "modules/analyzers/rule.h"

namespace marmot {

DeviceMovedRule::DeviceMovedRule(Context& context, ModuleStatus& status)
    : context_(context), status_(status) {
    attachment_changed_ = context.core.bus.subscribe<AttachmentChanged>(
        [this](const AttachmentChanged& change) { onAttachmentChanged(change); });
}

void DeviceMovedRule::configure(OptionReader& options, const ModuleConfig& /*config*/) {
    enabled_ = options.flag("device_moved_enabled", true);
}

void DeviceMovedRule::onAttachmentChanged(const AttachmentChanged& change) {
    const Inventory& inventory = context_.core.inventory;
    // Only wired ports count, the access points of Wi-Fi are no ports of the Inventory.
    if (!enabled_ || !change.before || *change.before == change.after ||
        inventory.ports().find(*change.before) == nullptr ||
        inventory.ports().find(change.after) == nullptr) {
        return;
    }
    const std::string mac = change.mac.toString();
    const std::string device = inventory.displayName(change.mac);
    Details details = {
        {"mac", mac}, {"from", portText(*change.before)}, {"to", portText(change.after)}};
    context_.core.alerts.fire(
        kType, change.mac, "",
        device + " moved from " + portText(*change.before) + " to " + portText(change.after),
        std::move(details));
    countAlert(status_, context_.clock.monotonicNow());
}

}  // namespace marmot
