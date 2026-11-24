#include "modules/analyzers/device_traffic_rule.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <variant>
#include <vector>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/rate_units.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/sustained.h"
#include "modules/analyzers/utils.h"

namespace marmot {

namespace {

/// The severity of each level, from the lowest.
constexpr std::array<Severity, 3> kLevelSeverities = {Severity::kInfo, Severity::kWarning,
                                                      Severity::kCritical};

}  // namespace

DeviceTrafficRule::DeviceTrafficRule(Context& context, ModuleStatus& status)
    : Rule(context, status) {
    // What the last run reported is carried on, so that the first settled level resolves it.
    for (const Alert& alert : openAlerts(context.core.alerts, kType)) {
        if (const auto* mac = std::get_if<MacAddr>(&alert.subject)) {
            devices_.try_emplace(*mac, Duration{});
        }
    }
    traffic_ = context.core.bus.subscribe<TrafficSample>(
        [this](const TrafficSample& sample) { onTraffic(sample); });
    input_released_ = context.core.bus.subscribe<InputReleased>(
        [this](const InputReleased& released) { onInputReleased(released); });
}

void DeviceTrafficRule::configure(OptionReader& options, const ModuleConfig& /*config*/) {
    hold_ = options.hold("device_traffic_hold_min");
    for (size_t i = 0; i < kTrafficFields.size(); ++i) {
        // The option of the module is the name of the field of an annotation with "device_".
        mbps_[i] =
            options.number("device_" + std::string(kTrafficFields[i].name), 1, kMaxTrafficMbps, 0);
    }
    // A level without a threshold settles as off, which resolves its alert.
    for (auto& [mac, entry] : devices_) {
        for (Sustained& level : entry.levels) {
            level.setHold(hold_);
        }
    }
}

void DeviceTrafficRule::onInputReleased(const InputReleased& released) {
    if (released.input == Input::kTrafficSamples) {
        devices_.clear();
    }
}

void DeviceTrafficRule::onTraffic(const TrafficSample& sample) {
    std::set<MacAddr> listed;
    for (const DeviceRate& device : sample.devices) {
        listed.insert(device.mac);
        checkDevice(device.mac, device.rx_bytes_per_s, device.tx_bytes_per_s);
    }
    // A TrafficSample covers all the traffic, so a device that is not in it had none.
    std::vector<MacAddr> absent;
    for (const auto& [mac, entry] : devices_) {
        if (!listed.contains(mac)) {
            absent.push_back(mac);
        }
    }
    for (const MacAddr& mac : absent) {
        checkDevice(mac, 0.0, 0.0);
    }
}

void DeviceTrafficRule::checkDevice(const MacAddr& mac, double rx, double tx) {
    // The thresholds of the device, its own where it has them.
    TrafficMbps mbps = mbps_;
    const auto& notes = context().core.inventory.annotations();
    if (const auto note = notes.find(mac); note != notes.end()) {
        for (size_t i = 0; i < kTrafficFields.size(); ++i) {
            mbps[i] = (note->second.*kTrafficFields[i].field).value_or(mbps[i]);
        }
    }
    std::array<bool, kLevels> raw{};
    bool any_raw = false;
    for (size_t level = 0; level < kLevels; ++level) {
        const uint64_t download = mbps[level];
        const uint64_t upload = mbps[kLevels + level];
        raw[level] = (download > 0 && rx >= static_cast<double>(download * kBytesPerMbit)) ||
                     (upload > 0 && tx >= static_cast<double>(upload * kBytesPerMbit));
        any_raw = any_raw || raw[level];
    }
    auto found = devices_.find(mac);
    if (found == devices_.end()) {
        // A device that is not over a threshold has nothing to hold.
        if (!any_raw || devices_.size() >= kMaxDevices) {
            return;
        }
        found = devices_.try_emplace(mac, hold_).first;
    }
    TrafficEntry& entry = found->second;
    const TimePoint now = context().clock.monotonicNow();
    const std::optional<size_t> before = activeLevel(entry);
    for (size_t level = 0; level < kLevels; ++level) {
        entry.levels[level].update(raw[level], std::nullopt, now);
    }
    reportDevice(mac, entry, rx, tx, mbps, before);
    const bool all_off = std::ranges::all_of(
        entry.levels, [](const Sustained& level) { return level.level() == false; });
    if (all_off && !any_raw) {
        devices_.erase(found);
    }
}

std::optional<size_t> DeviceTrafficRule::activeLevel(const TrafficEntry& entry) {
    std::optional<size_t> active;
    for (size_t level = 0; level < kLevels; ++level) {
        if (entry.levels[level].level() == true) {
            active = level;
        }
    }
    return active;
}

void DeviceTrafficRule::reportDevice(const MacAddr& mac, const TrafficEntry& entry, double rx,
                                     double tx, const TrafficMbps& mbps,
                                     std::optional<size_t> before) {
    AlertManager& alerts = context().core.alerts;
    const std::optional<size_t> active = activeLevel(entry);
    // A level above the active one that is not known yet may be the one that an alert of the last
    // run is open for, so nothing is decided until it settles.
    for (size_t level = active ? *active + 1 : 0; level < kLevels; ++level) {
        if (!entry.levels[level].level()) {
            return;
        }
    }
    if (!active) {
        alerts.set(kType, mac, "", false);
        return;
    }
    // The direction that is over its threshold, the download if both are, and if neither is
    // (the rate fell inside the hold) the one that has a threshold.
    const uint64_t download = mbps[*active];
    const uint64_t upload = mbps[kLevels + *active];
    const bool down =
        download > 0 && (rx >= static_cast<double>(download * kBytesPerMbit) || upload == 0 ||
                         tx < static_cast<double>(upload * kBytesPerMbit));
    const double rate = (down ? rx : tx) / static_cast<double>(kBytesPerMbit);
    alerts.set(kType, mac, "", true,
               context().core.inventory.displayName(mac) +
                   (down ? " downloads at " : " uploads at ") + whole(rate) + " Mbit/s",
               {{"direction", down ? "download" : "upload"},
                {"rate", whole(rate)},
                {"threshold", std::to_string(down ? download : upload)}},
               kLevelSeverities[*active]);
    if (active != before) {
        countAlert(context().clock.monotonicNow());
    }
}

}  // namespace marmot
