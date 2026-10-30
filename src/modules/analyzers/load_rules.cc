#include "modules/analyzers/load_rules.h"

#include <array>
#include <cmath>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <variant>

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
    wan_interface_.clear();
    // What the last run reported is carried on, so that the first settled level resolves it.
    radios_.clear();
    for (const Alert& alert : openAlerts(context.core.alerts, AlertType::kWifiChannelOverloaded)) {
        radios_.try_emplace(alert.key, Duration{});
    }
    applyConfig(context.config);
    wan_ =
        context.core.bus.subscribe<WanSample>([this](const WanSample& sample) { onWan(sample); });
    radio_ = context.core.bus.subscribe<RadioSample>(
        [this](const RadioSample& sample) { onRadio(sample); });
    return {};
}

void LoadRules::reload(const ModuleConfig& config) { applyConfig(config); }

void LoadRules::stop() {
    radio_.reset();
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
