#include "modules/analyzers/device_gone_rule.h"

#include <string>
#include <variant>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/core.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/subject.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/rule.h"

namespace marmot {

DeviceGoneRule::DeviceGoneRule(Context& context, ModuleStatus& status)
    : context_(context), status_(status) {
    // What the last run reported is carried on, so that the first decided level resolves it.
    for (const Alert& alert : openAlerts(context.core.alerts, kType)) {
        if (const auto* mac = std::get_if<MacAddr>(&alert.subject)) {
            gone_.insert(*mac);
        }
    }
}

void DeviceGoneRule::configure(OptionReader& options, const ModuleConfig& /*config*/) {
    enabled_ = options.flag("device_gone_enabled", true);
    if (!enabled_) {
        resolveOpen(context_.core.alerts, kType);
        gone_.clear();
    }
}

void DeviceGoneRule::tick() {
    if (!enabled_) {
        return;
    }
    Core& core = context_.core;
    for (const auto& [mac, note] : core.inventory.annotations()) {
        const Device* device = core.inventory.device(mac);
        if (!note.important || device == nullptr) {
            continue;
        }
        // An unknown presence decides nothing.
        if (device->online.current() == false) {
            const std::string device_name = core.inventory.displayName(mac);
            core.alerts.set(kType, mac, "", true, device_name + " is offline",
                            {{"mac", mac.toString()}});
            if (gone_.insert(mac).second) {
                countAlert(status_, context_.clock.monotonicNow());
            }
        }
    }
    // The device left the Inventory, is online, or is not important any more.
    for (auto it = gone_.begin(); it != gone_.end();) {
        const Device* device = core.inventory.device(*it);
        const bool important = device != nullptr && core.inventory.important(*it);
        if (important && device->online.current() != true) {
            ++it;
            continue;
        }
        if (important) {
            core.alerts.set(kType, *it, "", false);
        } else {
            const Subject subject = *it;
            core.alerts.resolveUntracked([&](const Alert& alert) {
                return alert.type == kType && alert.subject == subject;
            });
        }
        it = gone_.erase(it);
    }
}

}  // namespace marmot
