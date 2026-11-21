#include "modules/analyzers/speed_changed_rule.h"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <variant>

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
#include "modules/analyzers/port_text.h"
#include "modules/analyzers/rule.h"

namespace marmot {

namespace {

/// Returns the speed in the detail `was` of the alert @p alert, or std::nullopt if there is none.
std::optional<uint32_t> speedBefore(const Alert& alert) {
    const auto was = std::ranges::find(alert.details, "was", &Detail::key);
    if (was == alert.details.end()) {
        return std::nullopt;
    }
    uint32_t speed = 0;
    const char* end = was->value.data() + was->value.size();
    const auto result = std::from_chars(was->value.data(), end, speed);
    if (result.ec != std::errc() || result.ptr != end || speed == 0) {
        return std::nullopt;
    }
    return speed;
}

}  // namespace

SpeedChangedRule::SpeedChangedRule(Context& context, ModuleStatus& status) : Rule(context, status) {
    // The baseline of a port is its newest valid speed in the saved log, or the speed that an open
    // alert says it was. A port whose input is released has no baseline, the saved log is older
    // than the gap.
    const Inventory& inventory = context.core.inventory;
    inventory.ports().forEach([&](const PortRef& ref, const Port& port) {
        if (!inventory.inputAvailable(inputOf(ref))) {
            return;
        }
        for (const auto& entry : port.link) {
            if (entry.value.carrier && entry.value.speed_mbps > 0) {
                setBaseline(ref, entry.value.speed_mbps);
            }
        }
    });
    for (const Alert& alert : openAlerts(context.core.alerts, kType)) {
        const auto* port = std::get_if<PortRef>(&alert.subject);
        const std::optional<uint32_t> was = port == nullptr ? std::nullopt : speedBefore(alert);
        if (was) {
            setBaseline(*port, *was);
        }
    }
    link_changed_ = context.core.bus.subscribe<LinkChanged>(
        [this](const LinkChanged& change) { onLinkChanged(change); });
    alert_disregarded_ = context.core.bus.subscribe<AlertDisregarded>(
        [this](const AlertDisregarded& change) { onAlertDisregarded(change); });
    input_released_ = context.core.bus.subscribe<InputReleased>(
        [this](const InputReleased& released) { onInputReleased(released); });
}

void SpeedChangedRule::configure(OptionReader& options, const ModuleConfig& /*config*/) {
    enabled_ = options.flag("speed_changed_enabled", true);
    if (!enabled_) {
        resolveOpen(context().core.alerts, kType);
        baselines_.clear();
    }
}

void SpeedChangedRule::onLinkChanged(const LinkChanged& change) {
    if (!enabled_ || !change.after.carrier || change.after.speed_mbps == 0) {
        return;
    }
    const PortRef& port = change.port;
    const auto known = baselines_.find(port);
    if (known == baselines_.end()) {
        setBaseline(port, change.after.speed_mbps);
    } else if (known->second != change.after.speed_mbps) {
        reportSpeed(port, change.after.speed_mbps, known->second);
        countAlert(context().clock.monotonicNow());
    } else {
        context().core.alerts.set(kType, port, "", false);
    }
}

void SpeedChangedRule::onAlertDisregarded(const AlertDisregarded& change) {
    const auto* port = std::get_if<PortRef>(&change.subject);
    if (port == nullptr || change.type != kType) {
        return;
    }
    // The current speed becomes the baseline, and a link that is down or unknown leaves none, so
    // that the next valid report sets it.
    const Port* known = context().core.inventory.ports().find(*port);
    const std::optional<LinkState> link = known == nullptr ? std::nullopt : known->link.current();
    if (link && link->carrier && link->speed_mbps > 0) {
        setBaseline(*port, link->speed_mbps);
    } else {
        baselines_.erase(*port);
    }
}

void SpeedChangedRule::onInputReleased(const InputReleased& released) {
    std::erase_if(baselines_,
                  [&](const auto& entry) { return inputOf(entry.first) == released.input; });
}

void SpeedChangedRule::setBaseline(const PortRef& port, uint32_t speed) {
    if (baselines_.contains(port) || baselines_.size() < Inventory::kMaxPorts) {
        baselines_[port] = speed;
    }
}

void SpeedChangedRule::reportSpeed(const PortRef& port, uint32_t speed, uint32_t was) {
    Details details = portDetails(port);
    details.push_back({"speed", std::to_string(speed)});
    details.push_back({"was", std::to_string(was)});
    context().core.alerts.set(kType, port, "", true,
                              portText(port) + " speed changed from " + std::to_string(was) +
                                  " Mbit/s to " + std::to_string(speed) + " Mbit/s",
                              std::move(details));
}

void SpeedChangedRule::tick() {
    const auto& ports = context().core.inventory.ports();
    std::erase_if(baselines_,
                  [&](const auto& entry) { return ports.find(entry.first) == nullptr; });
    // The conditions that hold are reported again, so that they follow the ignore rules.
    for (const auto& [port, speed] : baselines_) {
        const std::optional<LinkState> link = ports.find(port)->link.current();
        if (link && link->carrier && link->speed_mbps > 0 && link->speed_mbps != speed) {
            reportSpeed(port, link->speed_mbps, speed);
        }
    }
}

}  // namespace marmot
