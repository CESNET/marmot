#include "modules/analyzers/inventory_rules.h"

#include <expected>
#include <string>
#include <utility>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory_types.h"
#include "core/module.h"

namespace marmot {

std::expected<void, std::string> InventoryRules::start(Context& context) {
    context_ = &context;
    status_.state = ModuleState::kRunning;
    device_added_ = context.core.bus.subscribe<DeviceAdded>(
        [this](const DeviceAdded& added) { onDeviceAdded(added.mac); });
    return {};
}

void InventoryRules::reload(const ModuleConfig& /*config*/) {}

void InventoryRules::stop() {
    device_added_.reset();
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus InventoryRules::status() const { return status_; }

void InventoryRules::onDeviceAdded(const MacAddr& mac) {
    Core& core = context_->core;
    // New devices of the learning period are the network as it is, not news.
    if (core.learning()) {
        return;
    }
    const std::string mac_text = mac.toString();
    const std::string display = core.inventory.displayName(mac);
    Details details = {{"mac", mac_text}};
    std::string subject = display;
    const Device* device = core.inventory.device(mac);
    if (device != nullptr && !device->addrs.empty()) {
        const std::string ip = device->addrs.begin()->value.toString();
        details.push_back({"ip", ip});
        // Without a name the address says more than the MAC.
        if (display == mac_text) {
            subject = ip;
        }
    }
    if (display != mac_text) {
        details.push_back({"name", display});
    }
    core.alerts.fire(AlertType::kNewDevice, mac, "", "New device " + subject, std::move(details));
    ++status_.counters["alerts"];
    status_.last_data = context_->clock.monotonicNow();
}

}  // namespace marmot
