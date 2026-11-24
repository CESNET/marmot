#include "modules/analyzers/wifi_channel_overloaded_rule.h"

#include <cmath>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <variant>

#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/input.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/sustained.h"
#include "modules/analyzers/utils.h"

namespace marmot {

WifiChannelOverloadedRule::WifiChannelOverloadedRule(Context& context, ModuleStatus& status)
    : Rule(context, status) {
    radio_ = context.core.bus.subscribe<RadioSample>(
        [this](const RadioSample& sample) { onRadio(sample); });
    input_released_ = context.core.bus.subscribe<InputReleased>(
        [this](const InputReleased& released) { onInputReleased(released); });
}

void WifiChannelOverloadedRule::configure(OptionReader& options, const ModuleConfig& /*config*/) {
    enabled_ = options.flag("wifi_channel_overloaded_enabled", true);
    const uint64_t busy_percent = options.number("wifi_busy_percent", 1, 100, 90);
    hold_ = options.hold("wifi_channel_overloaded_hold_min");
    if (!enabled_) {
        resolveOpen(context().core.alerts, kType);
        radios_.clear();
    }
    for (auto& [phy, sustained] : radios_) {
        sustained.setHold(hold_);
        // A new threshold starts the hold again, the samples before it were judged by the old one.
        if (busy_percent != busy_percent_) {
            sustained.reset();
        }
    }
    busy_percent_ = busy_percent;
}

void WifiChannelOverloadedRule::onInputReleased(const InputReleased& released) {
    if (released.input == Input::kRadioSamples) {
        radios_.clear();
    }
}

void WifiChannelOverloadedRule::onRadio(const RadioSample& sample) {
    if (!enabled_) {
        return;
    }
    auto entry = radios_.find(sample.phy);
    if (entry == radios_.end()) {
        if (radios_.size() >= kMaxRadios) {
            return;
        }
        entry = radios_.try_emplace(sample.phy, hold_, kMaxRadioGap).first;
    }
    const TimePoint now = context().clock.monotonicNow();
    const double busy = std::floor(sample.busy_percent);
    const std::optional<bool> changed =
        entry->second.update(busy >= static_cast<double>(busy_percent_), busy, now);
    const std::optional<bool> level = entry->second.level();
    if (!level) {
        return;
    }
    // The text names the run that settled the level, not the current sample.
    std::string summary;
    Details details;
    if (const auto& range = entry->second.range(); *level && range) {
        const Duration hold = entry->second.settledHold();
        const std::string low = whole(range->min);
        const std::string high = whole(range->max);
        summary = "Channel of " + sample.phy + " busy over " + std::to_string(busy_percent_) +
                  " % of the time for " + holdText(hold) + " (min. " + low + " %, max. " + high +
                  " %)";
        details = {{"phy", sample.phy},
                   {"threshold", std::to_string(busy_percent_)},
                   {"hold_min", holdMinutes(hold)},
                   {"min", low},
                   {"max", high}};
    }
    context().core.alerts.set(kType, std::monostate{}, sample.phy, *level, std::move(summary),
                              std::move(details));
    if (changed == true) {
        countAlert(now);
    }
}

}  // namespace marmot
