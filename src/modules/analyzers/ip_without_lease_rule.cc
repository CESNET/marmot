#include "modules/analyzers/ip_without_lease_rule.h"

#include <chrono>
#include <string>
#include <variant>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/subject.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/rule.h"

namespace marmot {

IpWithoutLeaseRule::IpWithoutLeaseRule(Context& context, ModuleStatus& status)
    : Rule(context, status) {
    const TimePoint now = context.clock.monotonicNow();
    for (const Alert& alert : openAlerts(context.core.alerts, kType)) {
        const auto* mac = std::get_if<MacAddr>(&alert.subject);
        const auto ip = IpAddr::parse(alert.key);
        if (mac != nullptr && ip) {
            unleased_[{*mac, *ip}] = Unleased{.since = now, .active = true};
        }
    }
    input_released_ = context.core.bus.subscribe<InputReleased>(
        [this](const InputReleased& released) { onInputReleased(released); });
}

void IpWithoutLeaseRule::onInputReleased(const InputReleased& released) {
    if (released.input == Input::kLeases) {
        unleased_.clear();
    }
}

void IpWithoutLeaseRule::configure(OptionReader& options, const ModuleConfig& /*config*/) {
    enabled_ = options.flag("ip_without_lease_enabled", true);
    grace_ = options.minutes("lease_grace_min", 1, 1440, std::chrono::minutes{30});
    if (!enabled_) {
        resolveOpen(context().core.alerts, kType);
        unleased_.clear();
    }
}

bool IpWithoutLeaseRule::unleased(const Device& device, const IpAddr& ip, TimePoint now) const {
    const Inventory& inventory = context().core.inventory;
    const auto* seen = device.addrs.find(ip);
    if (ip.v6 || device.online.current() != true || seen == nullptr ||
        inventory.owner(ip) != device.mac ||
        now - seen->last_seen > inventory.tuning().offline_after) {
        return false;
    }
    return !device.lease || device.lease->ip != ip || device.lease->expires <= now;
}

void IpWithoutLeaseRule::tick() {
    Core& core = context().core;
    if (!enabled_ || !core.wallTimeUsable() || !core.inventory.inputAvailable(Input::kLeases)) {
        return;
    }
    const TimePoint now = context().clock.monotonicNow();
    for (auto it = unleased_.begin(); it != unleased_.end();) {
        const auto& [mac, ip] = it->first;
        Unleased& state = it->second;
        const Device* device = core.inventory.device(mac);
        // An unknown presence decides nothing.
        if (device != nullptr && !device->online.current().has_value()) {
            ++it;
        } else if (device == nullptr || !unleased(*device, ip, now)) {
            if (state.active) {
                core.alerts.set(kType, mac, ip.toString(), false);
            }
            it = unleased_.erase(it);
        } else {
            if (state.active || now - state.since >= grace_) {
                const std::string ip_text = ip.toString();
                core.alerts.set(
                    kType, mac, ip_text, true,
                    core.inventory.displayName(mac) + " uses " + ip_text + " without a DHCP lease",
                    {{"mac", mac.toString()}, {"ip", ip_text}});
                if (!state.active) {
                    state.active = true;
                    countAlert(now);
                }
            }
            ++it;
        }
    }
    core.inventory.devices().forEach([&](const MacAddr& mac, const Device& device) {
        for (const auto& entry : device.addrs) {
            if (unleased(device, entry.value, now)) {
                unleased_.try_emplace({mac, entry.value}, Unleased{.since = now, .active = false});
            }
        }
    });
}

}  // namespace marmot
