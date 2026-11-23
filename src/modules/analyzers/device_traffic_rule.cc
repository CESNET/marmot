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
        if (const auto* mac = std::get_if<MacAddr>(&alert.subject)) {
            devices_.try_emplace(*mac, Duration{},
                                 RestoredAlert{.id = alert.id, .level = levelOf(alert.severity)});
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
        for (SustainedReading<TrafficReading>& level : entry.levels) {
            level.setHold(hold_);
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
    // The reading of each level that qualifies, with the directions that are over.
    std::array<std::optional<TrafficReading>, kLevels> qualifying;
    for (size_t level = 0; level < kLevels; ++level) {
        const uint64_t download = mbps[level];
        const uint64_t upload = mbps[kLevels + level];
        TrafficReading reading{};
        if (download > 0 && rx >= static_cast<double>(download * kBytesPerMbit)) {
            reading.download =
                Rate{.mbps = rx / static_cast<double>(kBytesPerMbit), .threshold = download};
        }
        if (upload > 0 && tx >= static_cast<double>(upload * kBytesPerMbit)) {
            reading.upload =
                Rate{.mbps = tx / static_cast<double>(kBytesPerMbit), .threshold = upload};
        }
        if (reading.download || reading.upload) {
            reading.either = !reading.upload || (reading.download &&
                                                 reading.download->mbps >= reading.upload->mbps)
                                 ? *reading.download
                                 : *reading.upload;
            qualifying[level] = reading;
        }
    }
    const bool any_raw = std::ranges::any_of(
        qualifying,
        [](const std::optional<TrafficReading>& reading) { return reading.has_value(); });
    auto found = devices_.find(mac);
    if (found == devices_.end()) {
        // A device that is not over a threshold has nothing to hold.
        if (!any_raw || devices_.size() >= kMaxDevices) {
            return;
        }
        found = devices_.try_emplace(mac, hold_, std::nullopt).first;
    }
    TrafficEntry& entry = found->second;
    const TimePoint now = context().clock.monotonicNow();
    for (size_t level = 0; level < kLevels; ++level) {
        entry.levels[level].update(qualifying[level], now);
    }
    reportDevice(mac, entry);
    const bool all_off = std::ranges::all_of(
        entry.levels,
        [](const SustainedReading<TrafficReading>& level) { return level.level() == false; });
    if (all_off && !any_raw) {
        devices_.erase(found);
    }
}

DeviceTrafficRule::TrafficReading DeviceTrafficRule::combine(const TrafficReading& kept,
                                                             const TrafficReading& sample) {
    const auto lower = [](const Rate& a, const Rate& b) { return b.mbps < a.mbps ? b : a; };
    TrafficReading run{.download = std::nullopt,
                       .upload = std::nullopt,
                       .either = lower(kept.either, sample.either)};
    if (kept.download && sample.download) {
        run.download = lower(*kept.download, *sample.download);
    }
    if (kept.upload && sample.upload) {
        run.upload = lower(*kept.upload, *sample.upload);
    }
    return run;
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

void DeviceTrafficRule::reportDevice(const MacAddr& mac, TrafficEntry& entry) {
    AlertManager& alerts = context().core.alerts;
    const std::optional<size_t> active = activeLevel(entry);
    if (entry.restored) {
        // The level that the alert of the last run is open for may not be known yet. Until it
        // settles, a report that closes the alert or lowers it below that level waits, so that
        // the alert is not closed or lowered too early. One that keeps or raises the level goes
        // through. A new incident has no such alert and reports at once, and so does a device
        // whose alert is closed.
        const Alert* alert = alerts.find(entry.restored->id);
        const bool open = alert != nullptr && isOpen(*alert);
        if (open && !entry.levels[entry.restored->level].level() &&
            (!active || *active < entry.restored->level)) {
            return;
        }
        entry.restored.reset();
    }
    if (!active) {
        alerts.set(kType, mac, "", false);
        entry.reported.reset();
        return;
    }
    // A level that settled true has the reading that made it qualify.
    const std::optional<TrafficReading>& reading = entry.levels[*active].reading();
    if (!reading) {
        return;
    }
    // The direction that held the level through the run, the download if both did.
    Rate rate = reading->either;
    std::string verb = "downloading or uploading";
    std::string direction = "download or upload";
    if (reading->download) {
        rate = *reading->download;
        verb = "downloading";
        direction = "download";
    } else if (reading->upload) {
        rate = *reading->upload;
        verb = "uploading";
        direction = "upload";
    }
    const Duration hold = entry.levels[*active].settledHold();
    alerts.set(kType, mac, "", true,
               context().core.inventory.displayName(mac) + " " + verb + " over " +
                   wholeDown(rate.mbps) + " Mbit/s for " + holdText(hold),
               {{"direction", direction},
                {"rate", wholeDown(rate.mbps)},
                {"threshold", std::to_string(rate.threshold)},
                {"hold_min", holdMinutes(hold)}},
               kLevelSeverities[*active]);
    // A level counts when it becomes reportable, also if an ignore rule keeps it from opening.
    if (active != entry.reported) {
        countAlert(context().clock.monotonicNow());
        entry.reported = active;
    }
}

}  // namespace marmot
