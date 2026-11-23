#include "modules/analyzers/device_traffic_rule.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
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

/// The key of the alert of each direction, which is also what its details call it.
constexpr std::array<std::string_view, 2> kDirectionKeys = {"download", "upload"};

/// What the text of the alert of each direction says the device does.
constexpr std::array<std::string_view, 2> kDirectionVerbs = {"downloading", "uploading"};

/// Returns the level of @p severity, the highest one if it is not a level of the rule.
size_t levelOf(Severity severity) {
    const auto* const found = std::ranges::find(kLevelSeverities, severity);
    return std::min(static_cast<size_t>(found - kLevelSeverities.begin()),
                    kLevelSeverities.size() - 1);
}

}  // namespace

DeviceTrafficRule::DeviceTrafficRule(Context& context, ModuleStatus& status)
    : Rule(context, status) {
    // What the last run reported is carried on, so that the first settled level resolves it.
    for (const Alert& alert : openAlerts(context.core.alerts, kType)) {
        const auto* mac = std::get_if<MacAddr>(&alert.subject);
        const auto* key = std::ranges::find(kDirectionKeys, alert.key);
        if (mac != nullptr && key != kDirectionKeys.end()) {
            const auto direction = static_cast<size_t>(key - kDirectionKeys.begin());
            devices_.try_emplace(*mac, Duration{}).first->second.directions[direction].restored =
                RestoredAlert{.id = alert.id, .level = levelOf(alert.severity)};
        }
    }
    traffic_ = context.core.bus.subscribe<TrafficSample>(
        [this](const TrafficSample& sample) { onTraffic(sample); });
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
        for (DirectionState& state : entry.directions) {
            for (SustainedReading<Rate>& level : state.levels) {
                level.setHold(hold_);
            }
        }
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
    // The reading of each level of each direction that qualifies, with the threshold of that
    // direction.
    const std::array<double, kDirections> rates = {rx, tx};
    std::array<std::array<std::optional<Rate>, kLevels>, kDirections> qualifying;
    bool any_raw = false;
    for (size_t direction = 0; direction < kDirections; ++direction) {
        for (size_t level = 0; level < kLevels; ++level) {
            const uint64_t threshold = mbps[(direction * kLevels) + level];
            if (threshold > 0 &&
                rates[direction] >= static_cast<double>(threshold * kBytesPerMbit)) {
                qualifying[direction][level] =
                    Rate{.mbps = rates[direction] / static_cast<double>(kBytesPerMbit),
                         .threshold = threshold};
                any_raw = true;
            }
        }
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
    bool all_off = true;
    for (size_t direction = 0; direction < kDirections; ++direction) {
        DirectionState& state = entry.directions[direction];
        for (size_t level = 0; level < kLevels; ++level) {
            state.levels[level].update(qualifying[direction][level], now);
            all_off = all_off && state.levels[level].level() == false;
        }
        reportDirection(mac, direction, state);
    }
    if (all_off && !any_raw) {
        devices_.erase(found);
    }
}

DeviceTrafficRule::Rate DeviceTrafficRule::lowest(const Rate& kept, const Rate& sample) {
    return sample.mbps < kept.mbps ? sample : kept;
}

std::optional<size_t> DeviceTrafficRule::activeLevel(const DirectionState& state) {
    std::optional<size_t> active;
    for (size_t level = 0; level < kLevels; ++level) {
        if (state.levels[level].level() == true) {
            active = level;
        }
    }
    return active;
}

void DeviceTrafficRule::reportDirection(const MacAddr& mac, size_t direction,
                                        DirectionState& state) {
    AlertManager& alerts = context().core.alerts;
    const std::string key(kDirectionKeys[direction]);
    const std::optional<size_t> active = activeLevel(state);
    if (state.restored) {
        // The level that the alert of the last run is open for may not be known yet. Until it
        // settles, a report that closes the alert or lowers it below that level waits, so that
        // the alert is not closed or lowered too early. One that keeps or raises the level goes
        // through. A new incident has no such alert and reports at once, and so does a direction
        // whose alert is closed.
        const Alert* alert = alerts.find(state.restored->id);
        const bool open = alert != nullptr && isOpen(*alert);
        if (open && !state.levels[state.restored->level].level() &&
            (!active || *active < state.restored->level)) {
            return;
        }
        state.restored.reset();
    }
    if (!active) {
        alerts.set(kType, mac, key, false);
        state.reported.reset();
        return;
    }
    // A level that settled true has the reading that made it qualify.
    const std::optional<Rate>& rate = state.levels[*active].reading();
    if (!rate) {
        return;
    }
    const Duration hold = state.levels[*active].settledHold();
    alerts.set(kType, mac, key, true,
               context().core.inventory.displayName(mac) + " " +
                   std::string(kDirectionVerbs[direction]) + " over " + wholeDown(rate->mbps) +
                   " Mbit/s for " + holdText(hold),
               {{"direction", key},
                {"rate", wholeDown(rate->mbps)},
                {"threshold", std::to_string(rate->threshold)},
                {"hold_min", holdMinutes(hold)}},
               kLevelSeverities[*active]);
    // A level counts when it becomes reportable, also if an ignore rule keeps it from opening.
    if (active != state.reported) {
        countAlert(context().clock.monotonicNow());
        state.reported = active;
    }
}

}  // namespace marmot
