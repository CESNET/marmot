#include "modules/analyzers/load_rules.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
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
#include "core/subject.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/option_reader.h"
#include "modules/analyzers/sustained.h"

namespace marmot {

namespace {

/// The bytes per second of a link of one megabit per second.
constexpr uint64_t kBytesPerMbit = 125000;

/// The severity of each level of the traffic rule, from the lowest.
constexpr std::array<Severity, 3> kLevelSeverities = {Severity::kInfo, Severity::kWarning,
                                                      Severity::kCritical};

/// Returns @p value rounded to a whole number, as text.
std::string whole(double value) { return std::to_string(std::lround(value)); }

/// Returns the share of @p part in @p total in percent, 0 if there is no total.
double percentOf(double part, double total) { return total > 0 ? 100.0 * part / total : 0.0; }

}  // namespace

std::expected<void, std::string> LoadRules::start(Context& context) {
    context_ = &context;
    status_ = ModuleStatus{};
    status_.state = ModuleState::kRunning;
    for (Direction& direction : directions_) {
        direction.sustained = Sustained(Duration{});
    }
    wan_interface_.clear();
    // What the last run reported is carried on, so that the first settled level resolves it.
    devices_.clear();
    for (const Alert& alert : openAlerts(context.core.alerts, AlertType::kDeviceTraffic)) {
        if (const auto* mac = std::get_if<MacAddr>(&alert.subject)) {
            devices_.try_emplace(*mac, Duration{});
        }
    }
    radios_.clear();
    for (const Alert& alert : openAlerts(context.core.alerts, AlertType::kWifiChannelOverloaded)) {
        radios_.try_emplace(alert.key, Duration{});
    }
    applyConfig(context.config);
    wan_ =
        context.core.bus.subscribe<WanSample>([this](const WanSample& sample) { onWan(sample); });
    traffic_ = context.core.bus.subscribe<TrafficSample>(
        [this](const TrafficSample& sample) { onTraffic(sample); });
    radio_ = context.core.bus.subscribe<RadioSample>(
        [this](const RadioSample& sample) { onRadio(sample); });
    return {};
}

void LoadRules::reload(const ModuleConfig& config) { applyConfig(config); }

void LoadRules::stop() {
    radio_.reset();
    traffic_.reset();
    wan_.reset();
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus LoadRules::status() const { return status_; }

void LoadRules::applyConfig(const ModuleConfig& config) {
    AlertManager& alerts = context_->core.alerts;
    OptionReader options(config);
    saturated_enabled_ = options.flag("wan_saturated_enabled", true);
    wifi_enabled_ = options.flag("wifi_enabled", true);
    wan_percent_ = options.number("wan_percent", 1, 100, 95);
    busy_percent_ = options.number("wifi_busy_percent", 1, 100, 90);
    const Duration wan_hold = options.hold("wan_hold_min");
    traffic_hold_ = options.hold("device_traffic_hold_min");
    for (size_t i = 0; i < kTrafficFields.size(); ++i) {
        // The option of the module is the name of the field of an annotation with "device_".
        traffic_mbps_[i] =
            options.number("device_" + std::string(kTrafficFields[i].name), 1, kMaxTrafficMbps, 0);
    }
    wifi_hold_ = options.hold("wifi_hold_min");
    directions_[0].bytes_per_s = options.number("wan_download_mbps", 1, 100000, 0) * kBytesPerMbit;
    directions_[1].bytes_per_s = options.number("wan_upload_mbps", 1, 100000, 0) * kBytesPerMbit;
    status_.message = options.message();

    // The alerts of another interface than the WAN are over, also those loaded at the start.
    const bool renamed = wan_interface_ != config.wan_interface;
    wan_interface_ = config.wan_interface;
    for (const Alert& alert : openAlerts(alerts, AlertType::kWanSaturated)) {
        if (alert.subject != Subject{NetworkName{.name = wan_interface_}}) {
            alerts.set(AlertType::kWanSaturated, alert.subject, alert.key, false);
        }
    }
    for (Direction& direction : directions_) {
        direction.sustained.setHold(wan_hold);
        if (renamed) {
            direction.sustained = Sustained(wan_hold);
        }
        // A direction that is not evaluated any more resolves what it reported.
        if (!saturated_enabled_ || direction.bytes_per_s == 0) {
            for (const Alert& alert : openAlerts(alerts, AlertType::kWanSaturated)) {
                if (alert.key == direction.name) {
                    alerts.set(AlertType::kWanSaturated, alert.subject, alert.key, false);
                }
            }
            direction.sustained = Sustained(wan_hold);
        }
    }
    // A level without a threshold settles as off, which resolves its alert.
    for (auto& [mac, entry] : devices_) {
        for (Sustained& level : entry.levels) {
            level.setHold(traffic_hold_);
        }
    }
    if (!wifi_enabled_) {
        resolveOpen(alerts, AlertType::kWifiChannelOverloaded);
        radios_.clear();
    }
    for (auto& [phy, sustained] : radios_) {
        sustained.setHold(wifi_hold_);
    }
}

void LoadRules::onWan(const WanSample& sample) {
    if (!saturated_enabled_) {
        return;
    }
    const TimePoint now = context_->clock.monotonicNow();
    for (Direction& direction : directions_) {
        if (direction.bytes_per_s == 0) {
            continue;
        }
        const double percent =
            percentOf(sample.*direction.rate, static_cast<double>(direction.bytes_per_s));
        const std::optional<bool> level =
            direction.sustained.update(percent >= static_cast<double>(wan_percent_), now);
        if (!level) {
            continue;
        }
        const std::string speed = std::to_string(direction.bytes_per_s / kBytesPerMbit);
        context_->core.alerts.set(
            AlertType::kWanSaturated, NetworkName{.name = wan_interface_}, direction.name, *level,
            "WAN " + std::string(direction.name) + " is at " + whole(percent) + " % of " + speed +
                " Mbit/s",
            {{"direction", std::string(direction.name)}, {"percent", whole(percent)}});
        if (*level) {
            ++status_.counters["alerts"];
            status_.last_data = now;
        }
    }
}

void LoadRules::onTraffic(const TrafficSample& sample) {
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

void LoadRules::checkDevice(const MacAddr& mac, double rx, double tx) {
    // The thresholds of the device, its own where it has them.
    TrafficMbps mbps = traffic_mbps_;
    const auto& notes = context_->core.inventory.annotations();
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
        if (!any_raw || devices_.size() >= kMaxFollowed) {
            return;
        }
        found = devices_.try_emplace(mac, traffic_hold_).first;
    }
    TrafficEntry& entry = found->second;
    const TimePoint now = context_->clock.monotonicNow();
    const std::optional<size_t> before = activeLevel(entry);
    bool changed = false;
    for (size_t level = 0; level < kLevels; ++level) {
        if (const std::optional<bool> settled = entry.levels[level].update(raw[level], now)) {
            entry.settled[level] = settled;
            changed = true;
        }
    }
    if (changed) {
        reportDevice(mac, entry, rx, tx, mbps, before);
    }
    const bool all_off = std::ranges::all_of(
        entry.settled, [](const std::optional<bool>& settled) { return settled == false; });
    if (all_off && !any_raw) {
        devices_.erase(found);
    }
}

std::optional<size_t> LoadRules::activeLevel(const TrafficEntry& entry) {
    std::optional<size_t> active;
    for (size_t level = 0; level < kLevels; ++level) {
        if (entry.settled[level] == true) {
            active = level;
        }
    }
    return active;
}

void LoadRules::reportDevice(const MacAddr& mac, const TrafficEntry& entry, double rx, double tx,
                             const TrafficMbps& mbps, std::optional<size_t> before) {
    AlertManager& alerts = context_->core.alerts;
    const std::optional<size_t> active = activeLevel(entry);
    // A level above the active one that is not known yet may be the one that an alert of the last
    // run is open for, so nothing is decided until it settles.
    for (size_t level = active ? *active + 1 : 0; level < kLevels; ++level) {
        if (!entry.settled[level]) {
            return;
        }
    }
    for (size_t level = 0; level < kLevels; ++level) {
        const std::string key(severityName(kLevelSeverities[level]));
        if (active != level) {
            alerts.set(AlertType::kDeviceTraffic, mac, key, false);
            continue;
        }
        // The direction that is over its threshold, the download if both are, and if neither is
        // (the rate fell inside the hold) the one that has a threshold.
        const uint64_t download = mbps[level];
        const uint64_t upload = mbps[kLevels + level];
        const bool down =
            download > 0 && (rx >= static_cast<double>(download * kBytesPerMbit) || upload == 0 ||
                             tx < static_cast<double>(upload * kBytesPerMbit));
        const double rate = (down ? rx : tx) / static_cast<double>(kBytesPerMbit);
        alerts.set(AlertType::kDeviceTraffic, mac, key, true,
                   context_->core.inventory.displayName(mac) +
                       (down ? " downloads at " : " uploads at ") + whole(rate) + " Mbit/s",
                   {{"direction", down ? "download" : "upload"},
                    {"rate", whole(rate)},
                    {"threshold", std::to_string(down ? download : upload)}},
                   kLevelSeverities[level]);
        if (active != before) {
            ++status_.counters["alerts"];
            status_.last_data = context_->clock.monotonicNow();
        }
    }
}

void LoadRules::onRadio(const RadioSample& sample) {
    if (!wifi_enabled_) {
        return;
    }
    auto entry = radios_.find(sample.phy);
    if (entry == radios_.end()) {
        if (radios_.size() >= kMaxFollowed) {
            return;
        }
        entry = radios_.try_emplace(sample.phy, wifi_hold_).first;
    }
    const TimePoint now = context_->clock.monotonicNow();
    const std::optional<bool> level =
        entry->second.update(sample.busy_percent >= static_cast<double>(busy_percent_), now);
    if (!level) {
        return;
    }
    context_->core.alerts.set(AlertType::kWifiChannelOverloaded, std::monostate{}, sample.phy,
                              *level,
                              "The Wi-Fi channel of " + sample.phy + " is busy " +
                                  whole(sample.busy_percent) + " % of the time",
                              {{"phy", sample.phy}, {"busy", whole(sample.busy_percent)}});
    if (*level) {
        ++status_.counters["alerts"];
        status_.last_data = now;
    }
}

}  // namespace marmot
