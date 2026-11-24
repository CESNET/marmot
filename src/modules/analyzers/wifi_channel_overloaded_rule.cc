#include "modules/analyzers/wifi_channel_overloaded_rule.h"

#include <optional>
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
    const std::optional<bool> changed = entry->second.update(
        sample.busy_percent >= static_cast<double>(busy_percent_), std::nullopt, now);
    const std::optional<bool> level = entry->second.level();
    if (!level) {
        return;
    }
    context().core.alerts.set(kType, std::monostate{}, sample.phy, *level,
                              "The Wi-Fi channel of " + sample.phy + " is busy " +
                                  whole(sample.busy_percent) + " % of the time",
                              {{"phy", sample.phy}, {"busy", whole(sample.busy_percent)}});
    if (changed == true) {
        countAlert(now);
    }
}

}  // namespace marmot
