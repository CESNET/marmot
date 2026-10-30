#include "modules/analyzers/load_rules.h"

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <variant>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "core/subject.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/option_reader.h"
#include "modules/analyzers/sustained.h"

namespace marmot {

namespace {

/// The bytes per second of a link of one megabit per second.
constexpr uint64_t kBytesPerMbit = 125000;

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
    // What the last run reported is carried on, so that the first settled level resolves it.
    devices_.clear();
    for (const Alert& alert : openAlerts(context.core.alerts, AlertType::kDeviceDominating)) {
        if (const auto* mac = std::get_if<MacAddr>(&alert.subject)) {
            devices_.try_emplace(*mac, Duration{});
        }
    }
    radios_.clear();
    for (const Alert& alert : openAlerts(context.core.alerts, AlertType::kWifiChannelOverloaded)) {
        radios_.try_emplace(alert.key, Duration{});
    }
    applyConfig(context.config);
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
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus LoadRules::status() const { return status_; }

void LoadRules::applyConfig(const ModuleConfig& config) {
    AlertManager& alerts = context_->core.alerts;
    OptionReader options(config);
    saturated_enabled_ = options.flag("wan_saturated_enabled", true);
    dominating_enabled_ = options.flag("device_dominating_enabled", true);
    wifi_enabled_ = options.flag("wifi_enabled", true);
    wan_percent_ = options.number("wan_percent", 1, 100, 95);
    share_percent_ = options.number("device_share_percent", 1, 100, 90);
    busy_percent_ = options.number("wifi_busy_percent", 1, 100, 90);
    const Duration wan_hold = options.hold("wan_hold_min");
    device_hold_ = options.hold("device_hold_min");
    wifi_hold_ = options.hold("wifi_hold_min");
    directions_[0].bytes_per_s = options.number("wan_download_mbps", 1, 100000, 0) * kBytesPerMbit;
    directions_[1].bytes_per_s = options.number("wan_upload_mbps", 1, 100000, 0) * kBytesPerMbit;
    status_.message = options.message();

    bool any_speed = false;
    for (Direction& direction : directions_) {
        any_speed = any_speed || direction.bytes_per_s > 0;
        direction.sustained.setHold(wan_hold);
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
    if (!dominating_enabled_ || !any_speed) {
        resolveOpen(alerts, AlertType::kDeviceDominating);
        devices_.clear();
    }
    for (auto& [mac, sustained] : devices_) {
        sustained.setHold(device_hold_);
    }
    if (!wifi_enabled_) {
        resolveOpen(alerts, AlertType::kWifiChannelOverloaded);
        radios_.clear();
    }
    for (auto& [phy, sustained] : radios_) {
        sustained.setHold(wifi_hold_);
    }
}

void LoadRules::onTraffic(const TrafficSample& sample) {
    std::array<double, 2> totals = {0.0, 0.0};
    for (const DeviceRate& device : sample.devices) {
        for (size_t i = 0; i < directions_.size(); ++i) {
            totals[i] += device.*directions_[i].rate;
        }
    }
    if (saturated_enabled_) {
        checkSaturation(totals);
    }
    if (dominating_enabled_) {
        checkDominance(sample, totals);
        settleAbsent(sample);
    }
}

void LoadRules::checkSaturation(const std::array<double, 2>& totals) {
    const TimePoint now = context_->clock.monotonicNow();
    for (size_t i = 0; i < directions_.size(); ++i) {
        Direction& direction = directions_[i];
        if (direction.bytes_per_s == 0) {
            continue;
        }
        const double percent = percentOf(totals[i], static_cast<double>(direction.bytes_per_s));
        const std::optional<bool> level =
            direction.sustained.update(percent >= static_cast<double>(wan_percent_), now);
        if (!level) {
            continue;
        }
        const std::string speed = std::to_string(direction.bytes_per_s / kBytesPerMbit);
        context_->core.alerts.set(
            AlertType::kWanSaturated, NetworkName{.name = "wan"}, direction.name, *level,
            "WAN " + std::string(direction.name) + " is at " + whole(percent) + " % of " + speed +
                " Mbit/s",
            {{"direction", std::string(direction.name)}, {"percent", whole(percent)}});
        if (*level) {
            ++status_.counters["alerts"];
            status_.last_data = now;
        }
    }
}

void LoadRules::checkDominance(const TrafficSample& sample, const std::array<double, 2>& totals) {
    Core& core = context_->core;
    const TimePoint now = context_->clock.monotonicNow();
    // The direction that is at the threshold, if any.
    std::array<bool, 2> hot = {false, false};
    for (size_t i = 0; i < directions_.size(); ++i) {
        const auto speed = static_cast<double>(directions_[i].bytes_per_s);
        hot[i] = speed > 0 && percentOf(totals[i], speed) >= static_cast<double>(wan_percent_);
    }
    std::erase_if(devices_,
                  [&](const auto& entry) { return core.inventory.device(entry.first) == nullptr; });
    for (const DeviceRate& device : sample.devices) {
        std::optional<size_t> dominated;
        for (size_t i = 0; i < directions_.size(); ++i) {
            if (hot[i] && percentOf(device.*directions_[i].rate, totals[i]) >=
                              static_cast<double>(share_percent_)) {
                dominated = i;
                break;
            }
        }
        auto entry = devices_.find(device.mac);
        if (entry == devices_.end()) {
            // A device that does not dominate has nothing to hold.
            if (!dominated || devices_.size() >= kMaxFollowed) {
                continue;
            }
            entry = devices_.try_emplace(device.mac, device_hold_).first;
        }
        const std::optional<bool> level = entry->second.update(dominated.has_value(), now);
        if (!level) {
            continue;
        }
        if (!*level) {
            core.alerts.set(AlertType::kDeviceDominating, device.mac, "", false);
            devices_.erase(entry);
        } else if (dominated) {
            const std::string_view direction = directions_[*dominated].name;
            const double share =
                percentOf(device.*directions_[*dominated].rate, totals[*dominated]);
            core.alerts.set(AlertType::kDeviceDominating, device.mac, "", true,
                            core.inventory.displayName(device.mac) + " uses " + whole(share) +
                                " % of the WAN " + std::string(direction),
                            {{"mac", device.mac.toString()},
                             {"direction", std::string(direction)},
                             {"share", whole(share)}});
            ++status_.counters["alerts"];
            status_.last_data = now;
        }
    }
}

void LoadRules::settleAbsent(const TrafficSample& sample) {
    const TimePoint now = context_->clock.monotonicNow();
    // A TrafficSample covers all the traffic, so a device that is not in it had none.
    std::set<MacAddr> listed;
    for (const DeviceRate& device : sample.devices) {
        listed.insert(device.mac);
    }
    for (auto entry = devices_.begin(); entry != devices_.end();) {
        const std::optional<bool> level =
            listed.contains(entry->first) ? std::nullopt : entry->second.update(false, now);
        if (level) {
            context_->core.alerts.set(AlertType::kDeviceDominating, entry->first, "", false);
            entry = devices_.erase(entry);
        } else {
            ++entry;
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
