#include "modules/analyzers/device_traffic_rule.h"

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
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
#include "core/subject.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/rate_units.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/sustained.h"
#include "modules/analyzers/utils.h"

namespace marmot {

namespace {

/// The key of the alert and the word of its summary for each direction.
struct DirectionText {
    std::string_view key;   ///< The key of the alert.
    std::string_view verb;  ///< What the device does.
};
constexpr std::array<DirectionText, 2> kDirectionTexts = {
    {{.key = "download", .verb = "downloading"}, {.key = "upload", .verb = "uploading"}}};

/// Returns @p bytes_per_s in whole Mbit/s, rounded down.
uint64_t wholeMbit(double bytes_per_s) {
    return static_cast<uint64_t>(std::floor(bytes_per_s / static_cast<double>(kBytesPerMbit)));
}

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
    severity_ = options.severity("device_traffic_severity", Severity::kWarning);
    mbps_[kDownload] = options.number("device_download_mbps", 1, kMaxTrafficMbps, 0);
    mbps_[kUpload] = options.number("device_upload_mbps", 1, kMaxTrafficMbps, 0);
    for (auto& [mac, entry] : devices_) {
        for (Sustained& direction : entry.directions) {
            direction.setHold(hold_);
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
    // The settings of the device, its own where it has them.
    TrafficMbps mbps = mbps_;
    Severity severity = severity_;
    const auto& notes = context().core.inventory.annotations();
    if (const auto note = notes.find(mac); note != notes.end()) {
        mbps[kDownload] = note->second.download_mbps.value_or(mbps[kDownload]);
        mbps[kUpload] = note->second.upload_mbps.value_or(mbps[kUpload]);
        severity = note->second.traffic_severity.value_or(severity);
    }
    const std::array<uint64_t, kDirections> rates = {wholeMbit(rx), wholeMbit(tx)};
    bool over = false;
    for (size_t direction = 0; direction < kDirections; ++direction) {
        over = over || (mbps[direction] > 0 && rates[direction] >= mbps[direction]);
    }
    auto found = devices_.find(mac);
    if (found == devices_.end()) {
        // A device that is not over a threshold has nothing to hold.
        if (!over || devices_.size() >= kMaxDevices) {
            return;
        }
        found = devices_.try_emplace(mac, hold_).first;
    }
    TrafficEntry& entry = found->second;
    bool off = true;
    for (size_t direction = 0; direction < kDirections; ++direction) {
        checkDirection(mac, entry, static_cast<Direction>(direction), mbps[direction],
                       rates[direction], severity);
        off = off && (mbps[direction] == 0 || entry.directions[direction].level() == false);
    }
    if (off && !over) {
        devices_.erase(found);
    }
}

void DeviceTrafficRule::checkDirection(const MacAddr& mac, TrafficEntry& entry, Direction direction,
                                       uint64_t mbps, uint64_t rate, Severity severity) {
    AlertManager& alerts = context().core.alerts;
    const DirectionText& text = kDirectionTexts[direction];
    Sustained& sustained = entry.directions[direction];
    if (mbps == 0) {
        // A direction without a threshold resolves what it reported.
        alerts.resolveUntracked([&](const Alert& alert) {
            return alert.type == kType && alert.key == text.key && alert.subject == Subject{mac};
        });
        sustained.reset();
        entry.mbps[direction] = 0;
        return;
    }
    // A new threshold starts the hold again, the samples before were judged by the old one.
    if (mbps != entry.mbps[direction]) {
        sustained.reset();
        entry.mbps[direction] = mbps;
    }
    const TimePoint now = context().clock.monotonicNow();
    const std::optional<bool> changed =
        sustained.update(rate >= mbps, static_cast<double>(rate), now);
    const std::optional<bool> level = sustained.level();
    if (!level) {
        return;
    }
    // The text names the run that settled the level, not the current sample.
    std::string summary;
    Details details;
    if (const auto& range = sustained.range(); *level && range) {
        const Duration hold = sustained.settledHold();
        const std::string low = whole(range->min);
        const std::string high = whole(range->max);
        summary = context().core.inventory.displayName(mac);
        summary.append(" ")
            .append(text.verb)
            .append(" over ")
            .append(std::to_string(mbps))
            .append(" Mbit/s for ")
            .append(holdText(hold))
            .append(" (min. ")
            .append(low)
            .append(" Mbit/s, max. ")
            .append(high)
            .append(" Mbit/s)");
        details = {{"direction", std::string(text.key)},
                   {"threshold", std::to_string(mbps)},
                   {"hold_min", holdMinutes(hold)},
                   {"min", low},
                   {"max", high}};
    }
    alerts.set(kType, mac, text.key, *level, std::move(summary), std::move(details), severity);
    if (changed == true) {
        countAlert(now);
    }
}

}  // namespace marmot
