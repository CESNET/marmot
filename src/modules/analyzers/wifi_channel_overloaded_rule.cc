#include "modules/analyzers/wifi_channel_overloaded_rule.h"

#include <optional>
#include <string>
#include <utility>
#include <variant>

#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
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
}

void WifiChannelOverloadedRule::configure(OptionReader& options, const ModuleConfig& /*config*/) {
    enabled_ = options.flag("wifi_channel_overloaded_enabled", true);
    busy_percent_ = options.number("wifi_busy_percent", 1, 100, 90);
    hold_ = options.hold("wifi_channel_overloaded_hold_min");
    if (!enabled_) {
        resolveOpen(context().core.alerts, kType);
        radios_.clear();
    }
    for (auto& [phy, sustained] : radios_) {
        sustained.setHold(hold_);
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
        entry = radios_.try_emplace(sample.phy, hold_, kMaxRadioGap, lowest).first;
    }
    const TimePoint now = context().clock.monotonicNow();
    std::optional<RadioReading> qualifying;
    if (sample.busy_percent >= static_cast<double>(busy_percent_)) {
        qualifying = RadioReading{.busy_percent = sample.busy_percent,
                                  .busy_percent_threshold = busy_percent_};
    }
    const std::optional<bool> changed = entry->second.update(qualifying, now);
    const std::optional<bool> level = entry->second.level();
    if (!level) {
        return;
    }
    // The text is the share that held the level through the run, not the current load.
    std::string summary;
    Details details;
    if (const auto& reading = entry->second.reading(); *level && reading) {
        const Duration hold = entry->second.settledHold();
        summary = "Wi-Fi channel of " + sample.phy + " busy over " +
                  wholeDown(reading->busy_percent) + " % of the time for " + holdText(hold);
        details = {{"phy", sample.phy},
                   {"busy", wholeDown(reading->busy_percent)},
                   {"threshold", std::to_string(reading->busy_percent_threshold)},
                   {"hold_min", holdMinutes(hold)}};
    }
    context().core.alerts.set(kType, std::monostate{}, sample.phy, *level, std::move(summary),
                              std::move(details));
    if (changed == true) {
        countAlert(now);
    }
}

}  // namespace marmot
