#include "modules/analyzers/link_rules.h"

#include <chrono>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <variant>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/subject.h"
#include "modules/analyzers/open_alerts.h"

namespace marmot {

namespace {

/// How often the counters of the ports are looked at.
constexpr Duration kTickInterval = std::chrono::minutes{1};

/// The longest time between two ticks that make a rate, three ticks.
constexpr Duration kMaxTickGap = 3 * kTickInterval;

/// The fewest errors in a tick that make an error rate.
constexpr uint64_t kMinErrors = 10;

/// Returns the name of @p port for people: the port, with the switch if it is on one.
std::string portText(const PortRef& port) {
    return port.switch_id.empty() ? port.name : port.switch_id + " " + port.name;
}

/// Returns the details that tell which port an alert is about.
Details portDetails(const PortRef& port) {
    Details details = {{"port", port.name}};
    if (!port.switch_id.empty()) {
        details.push_back({"switch", port.switch_id});
    }
    return details;
}

/// Returns the sum of the receive and send errors of @p counters.
uint64_t errorsOf(const Counters64& counters) { return counters.rx_errors + counters.tx_errors; }

/// Returns the sum of the received and sent packets of @p counters.
uint64_t packetsOf(const Counters64& counters) { return counters.rx_packets + counters.tx_packets; }

}  // namespace

std::expected<void, std::string> LinkRules::start(Context& context) {
    context_ = &context;
    status_ = ModuleStatus{};
    status_.state = ModuleState::kRunning;
    speeds_.clear();
    errors_.clear();
    // The ports that were down at the last run are reported again, or resolved by the link.
    down_.clear();
    for (const Alert& alert : openAlerts(context.core.alerts, AlertType::kPortDown)) {
        if (const auto* port = std::get_if<PortRef>(&alert.subject)) {
            down_.insert(*port);
        }
    }
    wan_down_.reset();
    wan_.clear();
    applyConfig(context.config);
    link_changed_ = context.core.bus.subscribe<LinkChanged>(
        [this](const LinkChanged& change) { onLinkChanged(change); });
    alert_disregarded_ = context.core.bus.subscribe<AlertDisregarded>(
        [this](const AlertDisregarded& change) { onAlertDisregarded(change); });
    interface_changed_ = context.core.bus.subscribe<InterfaceChanged>(
        [this](const InterfaceChanged& change) { onInterfaceChanged(change); });
    attachment_changed_ = context.core.bus.subscribe<AttachmentChanged>(
        [this](const AttachmentChanged& change) { onAttachmentChanged(change); });
    timer_ = context.timers.create([this] { tick(); });
    timer_->start(kTickInterval);
    return {};
}

void LinkRules::reload(const ModuleConfig& config) { applyConfig(config); }

void LinkRules::stop() {
    timer_.reset();
    attachment_changed_.reset();
    interface_changed_.reset();
    alert_disregarded_.reset();
    link_changed_.reset();
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus LinkRules::status() const { return status_; }

void LinkRules::applyConfig(const ModuleConfig& config) {
    AlertManager& alerts = context_->core.alerts;
    OptionReader options(config);
    port_down_enabled_ = options.flag("port_down_enabled", true);
    speed_changed_enabled_ = options.flag("speed_changed_enabled", true);
    error_rate_enabled_ = options.flag("error_rate_enabled", true);
    wan_down_enabled_ = options.flag("wan_down_enabled", true);
    device_moved_enabled_ = options.flag("device_moved_enabled", true);
    error_percent_ = options.number("error_percent", 1, 100, 1);
    error_hold_ = options.hold("error_hold_min");
    status_.message = options.message();
    // The alerts of another interface than the WAN are over, also those loaded at the start.
    alerts.resolveUntracked([&](const Alert& alert) {
        return alert.type == AlertType::kWanDown &&
               alert.subject != Subject{NetworkName{.name = config.wan_interface}};
    });
    if (wan_ != config.wan_interface) {
        wan_ = config.wan_interface;
        wan_down_.reset();
    }
    if (!port_down_enabled_) {
        resolveOpen(alerts, AlertType::kPortDown);
        down_.clear();
    }
    if (!speed_changed_enabled_) {
        speeds_.clear();
    }
    if (!error_rate_enabled_) {
        resolveOpen(alerts, AlertType::kErrorRate);
        errors_.clear();
    }
    for (auto& [port, state] : errors_) {
        state.sustained.setHold(error_hold_);
    }
    if (!wan_down_enabled_) {
        resolveOpen(alerts, AlertType::kWanDown);
        wan_down_.reset();
    } else {
        checkWan();
    }
}

void LinkRules::countAlert() {
    ++status_.counters["alerts"];
    status_.last_data = context_->clock.monotonicNow();
}

void LinkRules::onLinkChanged(const LinkChanged& change) {
    AlertManager& alerts = context_->core.alerts;
    const PortRef& port = change.port;
    // The loss of the carrier of the WAN device is the alert of the WAN.
    const Interface* wan = context_->core.inventory.interfaces().find(wan_);
    const bool wan_device = wan != nullptr && port.switch_id.empty() && port.name == wan->device;
    if (port_down_enabled_) {
        if (change.after.carrier) {
            // Also the WAN device, which may have been down before it became the WAN.
            alerts.set(AlertType::kPortDown, port, "", false);
            down_.erase(port);
        } else if (!wan_device && change.before && change.before->carrier) {
            // A port that was never connected, or whose state was unknown, does not alert.
            down_.insert(port);
            reportPortDown(port);
            countAlert();
        }
    }
    if (speed_changed_enabled_ && change.after.carrier && change.after.speed_mbps > 0) {
        const auto known = speeds_.find(port);
        if (known != speeds_.end() && known->second != change.after.speed_mbps) {
            Details details = portDetails(port);
            details.push_back({"speed", std::to_string(change.after.speed_mbps)});
            details.push_back({"was", std::to_string(known->second)});
            alerts.fire(AlertType::kSpeedChanged, port, "",
                        portText(port) + " runs at " + std::to_string(change.after.speed_mbps) +
                            " Mbit/s, was " + std::to_string(known->second) + " Mbit/s",
                        std::move(details));
            countAlert();
        }
        if (known != speeds_.end() || speeds_.size() < Inventory::kMaxPorts) {
            speeds_[port] = change.after.speed_mbps;
        }
    }
    // The WAN may be down with its interface still up, when its device lost the carrier.
    if (wan_down_enabled_ && port.switch_id.empty()) {
        checkWan();
    }
}

void LinkRules::onAlertDisregarded(const AlertDisregarded& change) {
    const auto* port = std::get_if<PortRef>(&change.subject);
    if (port != nullptr && change.type == AlertType::kPortDown) {
        down_.erase(*port);
    }
}

void LinkRules::onInterfaceChanged(const InterfaceChanged& change) {
    if (wan_down_enabled_ && change.network.name == wan_) {
        checkWan();
    }
}

void LinkRules::checkWan() {
    const Inventory& inventory = context_->core.inventory;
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
    const std::string reason = *up ? "no link on " + wan->device : "interface down";
    context_->core.alerts.set(AlertType::kWanDown, NetworkName{.name = wan_}, "", down,
                              "The WAN is down", {{"reason", reason}});
    if (down && wan_down_ != true) {
        countAlert();
    }
    wan_down_ = down;
}

void LinkRules::reportPortDown(const PortRef& port) {
    context_->core.alerts.set(AlertType::kPortDown, port, "", true,
                              portText(port) + " lost its link", portDetails(port));
}

void LinkRules::onAttachmentChanged(const AttachmentChanged& change) {
    const Inventory& inventory = context_->core.inventory;
    // Only wired ports count, the access points of Wi-Fi are no ports of the Inventory.
    if (!device_moved_enabled_ || !change.before || *change.before == change.after ||
        inventory.ports().find(*change.before) == nullptr ||
        inventory.ports().find(change.after) == nullptr) {
        return;
    }
    const std::string mac = change.mac.toString();
    const std::string device = inventory.displayName(change.mac);
    Details details = {
        {"mac", mac}, {"from", portText(*change.before)}, {"to", portText(change.after)}};
    context_->core.alerts.fire(
        AlertType::kDeviceMoved, change.mac, "",
        device + " moved from " + portText(*change.before) + " to " + portText(change.after),
        std::move(details));
    countAlert();
}

void LinkRules::tick() {
    timer_->start(kTickInterval);
    Core& core = context_->core;
    const TimePoint now = context_->clock.monotonicNow();
    const auto& ports = core.inventory.ports();
    std::erase_if(speeds_, [&](const auto& entry) { return ports.find(entry.first) == nullptr; });
    std::erase_if(errors_, [&](const auto& entry) { return ports.find(entry.first) == nullptr; });
    std::erase_if(down_, [&](const PortRef& port) { return ports.find(port) == nullptr; });
    // The conditions that hold are reported again, so that they follow the ignore rules.
    for (const PortRef& port : down_) {
        reportPortDown(port);
    }
    if (wan_down_enabled_) {
        checkWan();
    }
    if (!error_rate_enabled_) {
        return;
    }
    ports.forEach([&](const PortRef& ref, const Port& port) {
        ErrorState& state = errors_.try_emplace(ref, error_hold_, kMaxTickGap).first->second;
        // Counters that were not refreshed since the previous tick say nothing, the alert stays.
        if (state.seen == port.last_seen) {
            return;
        }
        // After a gap in the observations the baseline is dropped, as at the first look.
        const bool gap = state.seen && port.last_seen - *state.seen > kMaxTickGap;
        const std::optional<Counters64> before = gap ? std::nullopt : state.last;
        state.last = port.counters;
        state.seen = port.last_seen;
        // The first look at a port, a gap, a new epoch and a counter that went back only set the
        // baseline.
        if (!before || port.counters.epoch != before->epoch ||
            errorsOf(port.counters) < errorsOf(*before) ||
            packetsOf(port.counters) < packetsOf(*before)) {
            return;
        }
        const uint64_t errors = errorsOf(port.counters) - errorsOf(*before);
        const uint64_t packets = packetsOf(port.counters) - packetsOf(*before);
        const bool raw = errors >= kMinErrors && errors * 100 >= error_percent_ * packets;
        const std::optional<bool> changed = state.sustained.update(raw, now);
        if (const std::optional<bool> level = state.sustained.level()) {
            Details details = portDetails(ref);
            details.push_back({"errors", std::to_string(errors)});
            details.push_back({"packets", std::to_string(packets)});
            core.alerts.set(AlertType::kErrorRate, ref, "", *level,
                            "Errors on " + portText(ref) + ": " + std::to_string(errors) + " of " +
                                std::to_string(packets) + " packets in a minute",
                            std::move(details));
            if (changed == true) {
                countAlert();
            }
        }
    });
}

}  // namespace marmot
