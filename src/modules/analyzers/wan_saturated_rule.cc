#include "modules/analyzers/wan_saturated_rule.h"

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/input.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/subject.h"
#include "modules/analyzers/rate_units.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/sustained.h"
#include "modules/analyzers/utils.h"

namespace marmot {

namespace {

/// Returns the share of @p part in @p total in percent, rounded down, 0 if there is no total.
double percentOf(double part, double total) {
    return total > 0 ? std::floor(100.0 * part / total) : 0.0;
}

}  // namespace

WanSaturatedRule::WanSaturatedRule(Context& context, ModuleStatus& status) : Rule(context, status) {
    wan_ =
        context.core.bus.subscribe<WanSample>([this](const WanSample& sample) { onWan(sample); });
    input_released_ = context.core.bus.subscribe<InputReleased>(
        [this](const InputReleased& released) { onInputReleased(released); });
}

void WanSaturatedRule::configure(OptionReader& options, const ModuleConfig& config) {
    AlertManager& alerts = context().core.alerts;
    enabled_ = options.flag("wan_saturated_enabled", true);
    const uint64_t percent = options.number("wan_percent", 1, 100, 95);
    wan_hold_ = options.hold("wan_saturated_hold_min");
    const std::array<uint64_t, 2> speeds = {
        options.number("wan_download_mbps", 1, 100000, 0) * kBytesPerMbit,
        options.number("wan_upload_mbps", 1, 100000, 0) * kBytesPerMbit};

    // The alerts of another interface than the WAN are over, also those loaded at the start.
    const bool renamed = wan_interface_ != config.wan_interface;
    wan_interface_ = config.wan_interface;
    alerts.resolveUntracked([&](const Alert& alert) {
        return alert.type == kType && alert.subject != Subject{NetworkName{.name = wan_interface_}};
    });
    for (size_t i = 0; i < directions_.size(); ++i) {
        Direction& direction = directions_[i];
        direction.sustained.setHold(wan_hold_);
        // A new threshold or speed starts the hold again, the samples before were judged by the
        // old one.
        if (renamed || percent != percent_ || speeds[i] != direction.bytes_per_s) {
            direction.sustained.reset();
        }
        direction.bytes_per_s = speeds[i];
        // A direction that is not evaluated any more resolves what it reported.
        if (!enabled_ || direction.bytes_per_s == 0) {
            alerts.resolveUntracked([&](const Alert& alert) {
                return alert.type == kType && alert.key == direction.name;
            });
            direction.sustained.reset();
        }
    }
    percent_ = percent;
}

void WanSaturatedRule::onInputReleased(const InputReleased& released) {
    if (released.input != Input::kRouterLinks) {
        return;
    }
    for (Direction& direction : directions_) {
        direction.sustained.reset();
    }
}

void WanSaturatedRule::onWan(const WanSample& sample) {
    if (!enabled_) {
        return;
    }
    const TimePoint now = context().clock.monotonicNow();
    for (Direction& direction : directions_) {
        if (direction.bytes_per_s == 0) {
            continue;
        }
        const double percent =
            percentOf(sample.*direction.rate, static_cast<double>(direction.bytes_per_s));
        const std::optional<bool> changed =
            direction.sustained.update(percent >= static_cast<double>(percent_), percent, now);
        const std::optional<bool> level = direction.sustained.level();
        if (!level) {
            continue;
        }
        // The text names the run that settled the level, not the current sample.
        std::string summary;
        Details details;
        if (const auto& range = direction.sustained.range(); *level && range) {
            const Duration hold = direction.sustained.settledHold();
            const std::string speed = std::to_string(direction.bytes_per_s / kBytesPerMbit);
            const std::string low = whole(range->min);
            const std::string high = whole(range->max);
            summary = "WAN ";
            summary.append(direction.name)
                .append(" over ")
                .append(std::to_string(percent_))
                .append(" % of ")
                .append(speed)
                .append(" Mbit/s for ")
                .append(holdText(hold))
                .append(" (min. ")
                .append(low)
                .append(" %, max. ")
                .append(high)
                .append(" %)");
            details = {{"direction", std::string(direction.name)},
                       {"speed", speed},
                       {"threshold", std::to_string(percent_)},
                       {"hold_min", holdMinutes(hold)},
                       {"min", low},
                       {"max", high}};
        }
        context().core.alerts.set(kType, NetworkName{.name = wan_interface_}, direction.name,
                                  *level, std::move(summary), std::move(details));
        if (changed == true) {
            countAlert(now);
        }
    }
}

}  // namespace marmot
