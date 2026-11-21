#include "modules/analyzers/port_down_rule.h"

#include <variant>

#include "core/alert_manager.h"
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
#include "modules/analyzers/port_text.h"
#include "modules/analyzers/rule.h"

namespace marmot {

PortDownRule::PortDownRule(Context& context, ModuleStatus& status) : Rule(context, status) {
    // The ports that were down at the last run are reported again, or resolved by the link.
    for (const Alert& alert : openAlerts(context.core.alerts, kType)) {
        if (const auto* port = std::get_if<PortRef>(&alert.subject)) {
            down_.insert(*port);
        }
    }
    link_changed_ = context.core.bus.subscribe<LinkChanged>(
        [this](const LinkChanged& change) { onLinkChanged(change); });
    alert_disregarded_ = context.core.bus.subscribe<AlertDisregarded>(
        [this](const AlertDisregarded& change) { onAlertDisregarded(change); });
    input_released_ = context.core.bus.subscribe<InputReleased>(
        [this](const InputReleased& released) { onInputReleased(released); });
}

void PortDownRule::configure(OptionReader& options, const ModuleConfig& config) {
    enabled_ = options.flag("port_down_enabled", true);
    wan_ = config.wan_interface;
    if (!enabled_) {
        resolveOpen(context().core.alerts, kType);
        down_.clear();
    }
}

void PortDownRule::onLinkChanged(const LinkChanged& change) {
    if (!enabled_) {
        return;
    }
    const PortRef& port = change.port;
    // The loss of the carrier of the WAN device is the alert of the WAN.
    const Interface* wan = context().core.inventory.interfaces().find(wan_);
    const bool wan_device = wan != nullptr && port.switch_id.empty() && port.name == wan->device;
    if (change.after.carrier) {
        // Also the WAN device, which may have been down before it became the WAN.
        context().core.alerts.set(kType, port, "", false);
        down_.erase(port);
    } else if (!wan_device && change.before && change.before->carrier) {
        // A port that was never connected, or whose state was unknown, does not alert.
        down_.insert(port);
        reportPortDown(port);
        countAlert(context().clock.monotonicNow());
    }
}

void PortDownRule::onAlertDisregarded(const AlertDisregarded& change) {
    const auto* port = std::get_if<PortRef>(&change.subject);
    if (port != nullptr && change.type == kType) {
        down_.erase(*port);
    }
}

void PortDownRule::onInputReleased(const InputReleased& released) {
    std::erase_if(down_, [&](const PortRef& port) { return inputOf(port) == released.input; });
}

void PortDownRule::reportPortDown(const PortRef& port) {
    context().core.alerts.set(kType, port, "", true, portText(port) + " lost its link",
                              portDetails(port));
}

void PortDownRule::tick() {
    const auto& ports = context().core.inventory.ports();
    std::erase_if(down_, [&](const PortRef& port) { return ports.find(port) == nullptr; });
    // The conditions that hold are reported again, so that they follow the ignore rules.
    for (const PortRef& port : down_) {
        reportPortDown(port);
    }
}

}  // namespace marmot
