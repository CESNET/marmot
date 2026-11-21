#include "modules/analyzers/wan_down_rule.h"

#include <optional>
#include <string>

#include "core/alert_manager.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/subject.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/rule.h"

namespace marmot {

WanDownRule::WanDownRule(Context& context, ModuleStatus& status) : Rule(context, status) {
    link_changed_ = context.core.bus.subscribe<LinkChanged>(
        [this](const LinkChanged& change) { onLinkChanged(change); });
    interface_changed_ = context.core.bus.subscribe<InterfaceChanged>(
        [this](const InterfaceChanged& change) { onInterfaceChanged(change); });
    input_released_ = context.core.bus.subscribe<InputReleased>(
        [this](const InputReleased& released) { onInputReleased(released); });
}

void WanDownRule::configure(OptionReader& options, const ModuleConfig& config) {
    AlertManager& alerts = context().core.alerts;
    enabled_ = options.flag("wan_down_enabled", true);
    // The alerts of another interface than the WAN are over, also those loaded at the start.
    alerts.resolveUntracked([&](const Alert& alert) {
        return alert.type == kType &&
               alert.subject != Subject{NetworkName{.name = config.wan_interface}};
    });
    if (wan_ != config.wan_interface) {
        wan_ = config.wan_interface;
        wan_down_.reset();
    }
    if (!enabled_) {
        resolveOpen(alerts, kType);
        wan_down_.reset();
    } else {
        checkWan();
    }
}

void WanDownRule::onLinkChanged(const LinkChanged& change) {
    // The WAN may be down with its interface still up, when its device lost the carrier.
    if (enabled_ && change.port.switch_id.empty()) {
        checkWan();
    }
}

void WanDownRule::onInterfaceChanged(const InterfaceChanged& change) {
    if (enabled_ && change.network.name == wan_) {
        checkWan();
    }
}

void WanDownRule::onInputReleased(const InputReleased& released) {
    if (released.input == Input::kRouterLinks) {
        wan_down_.reset();
    }
}

void WanDownRule::checkWan() {
    const Inventory& inventory = context().core.inventory;
    const Interface* wan = inventory.interfaces().find(wan_);
    const std::optional<bool> up = wan == nullptr ? std::nullopt : wan->up.current();
    if (!up) {
        return;
    }
    // A device whose link is not reported yet decides nothing.
    const Port* port = inventory.ports().find(PortRef{.switch_id = "", .name = wan->device});
    const std::optional<LinkState> link = port == nullptr ? std::nullopt : port->link.current();
    if (port != nullptr && !link) {
        return;
    }
    const bool down = !*up || (link && !link->carrier);
    // The monotonic clock counts from the boot.
    if (down && !wan_down_ && context().clock.monotonicNow().time_since_epoch() < kBootGrace) {
        return;
    }
    const std::string reason = *up ? "no link on " + wan->device : "interface down";
    context().core.alerts.set(kType, NetworkName{.name = wan_}, "", down, "The WAN is down",
                              {{"reason", reason}});
    if (down && wan_down_ != true) {
        countAlert(context().clock.monotonicNow());
    }
    wan_down_ = down;
}

void WanDownRule::tick() {
    if (enabled_) {
        checkWan();
    }
}

}  // namespace marmot
