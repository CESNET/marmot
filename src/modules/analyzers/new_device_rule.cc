#include "modules/analyzers/new_device_rule.h"

#include <chrono>
#include <cstddef>
#include <iterator>
#include <string>
#include <utility>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/rule.h"

namespace marmot {

namespace {

/// How long a new device waits for its DHCP lease before its alert is decided.
constexpr Duration kNewDeviceDelay = std::chrono::minutes{1};

/// The most new devices that wait, further ones raise their alert at once.
constexpr size_t kMaxPending = 256;

/// Returns the address of @p device that names it best, which must have one.
///
/// This is the most recently seen IPv4 address, else the most recently seen one that is not IPv6
/// link-local, else the most recent one.
IpAddr bestAddr(const Device& device) {
    const IpAddr* v4 = nullptr;
    const IpAddr* routable = nullptr;
    // The history runs from the least to the most recently seen.
    for (const auto& entry : device.addrs) {
        if (!entry.value.v6) {
            v4 = &entry.value;
        } else if (!entry.value.isLinkLocalV6()) {
            routable = &entry.value;
        }
    }
    if (v4 != nullptr) {
        return *v4;
    }
    return routable != nullptr ? *routable : std::prev(device.addrs.end())->value;
}

}  // namespace

NewDeviceRule::NewDeviceRule(Context& context, ModuleStatus& status)
    : context_(context), status_(status) {
    device_added_ = context.core.bus.subscribe<DeviceAdded>(
        [this](const DeviceAdded& added) { onDeviceAdded(added.mac); });
}

void NewDeviceRule::configure(OptionReader& options, const ModuleConfig& /*config*/) {
    enabled_ = options.flag("new_device_enabled", true);
    if (!enabled_) {
        pending_.clear();
    }
}

void NewDeviceRule::onDeviceAdded(const MacAddr& mac) {
    if (!enabled_) {
        return;
    }
    if (pending_.size() >= kMaxPending) {
        raiseNewDevice(mac);
        return;
    }
    pending_.push_back(PendingDevice{.mac = mac, .added = context_.clock.monotonicNow()});
}

bool NewDeviceRule::knownByDhcp(const Device& device) const {
    bool known = false;
    context_.core.inventory.devices().forEach([&](const MacAddr& /*mac*/, const Device& other) {
        // Only a device that was there first makes this one known.
        if (known || other.first_seen >= device.first_seen) {
            return;
        }
        known = !device.client_id.empty() && other.client_id == device.client_id;
        for (const auto& entry : device.names) {
            known =
                known || (entry.value.source == NameSource::kDhcp && !entry.value.text.empty() &&
                          other.names.find(entry.value) != nullptr);
        }
    });
    return known;
}

void NewDeviceRule::decideNewDevice(const MacAddr& mac) {
    const Device* device = context_.core.inventory.device(mac);
    if (device == nullptr) {
        return;
    }
    if (mac.locallyAdministered() && knownByDhcp(*device)) {
        ++status_.counters["suppressed"];
        return;
    }
    raiseNewDevice(mac);
}

void NewDeviceRule::raiseNewDevice(const MacAddr& mac) {
    Core& core = context_.core;
    const std::string mac_text = mac.toString();
    const std::string display = core.inventory.displayName(mac);
    Details details = {{"mac", mac_text}};
    std::string subject = display;
    const Device* device = core.inventory.device(mac);
    if (device != nullptr && !device->addrs.empty()) {
        const std::string ip = bestAddr(*device).toString();
        details.push_back({"ip", ip});
        // Without a name the address says more than the MAC.
        if (display == mac_text) {
            subject = ip;
        }
    }
    if (display != mac_text) {
        details.push_back({"name", display});
    }
    core.alerts.fire(kType, mac, "", "New device " + subject, std::move(details));
    countAlert(status_, context_.clock.monotonicNow());
}

void NewDeviceRule::tick() {
    const TimePoint now = context_.clock.monotonicNow();
    while (!pending_.empty() && now - pending_.front().added >= kNewDeviceDelay) {
        const MacAddr mac = pending_.front().mac;
        pending_.pop_front();
        decideNewDevice(mac);
    }
}

void NewDeviceRule::stop() {
    // A device that waits for its lease is decided now, so that a restart does not lose its alert.
    for (const PendingDevice& device : pending_) {
        decideNewDevice(device.mac);
    }
    pending_.clear();
}

}  // namespace marmot
