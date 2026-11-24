#include "modules/analyzers/error_rate_rule.h"

#include <algorithm>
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
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/subject.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/port_text.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/sustained.h"
#include "modules/analyzers/utils.h"

namespace marmot {

namespace {

/// The longest time between two observations that make a rate, three ticks.
constexpr Duration kMaxTickGap = 3 * kTickInterval;

/// The fewest errors in a tick that make an error rate.
constexpr uint64_t kMinErrors = 10;

/// Returns the sum of the receive and send errors of @p counters.
uint64_t errorsOf(const Counters64& counters) { return counters.rx_errors + counters.tx_errors; }

/// Returns the sum of the received and sent packets of @p counters.
uint64_t packetsOf(const Counters64& counters) { return counters.rx_packets + counters.tx_packets; }

/// Returns the summary and the details of the alert of the port @p ref for the run that
/// @p sustained holds, which was over @p percent of the packets.
std::pair<std::string, Details> alertText(const PortRef& ref, const Sustained& sustained,
                                          uint64_t percent) {
    const Duration hold = sustained.settledHold();
    Details details = portDetails(ref);
    details.push_back({"hold_min", holdMinutes(hold)});
    const auto& range = sustained.range();
    if (!range) {
        return {"High error rate on " + portText(ref) + " for " + holdText(hold) +
                    " (no packets counted)",
                std::move(details)};
    }
    const std::string low = whole(range->min);
    const std::string high = whole(range->max);
    details.push_back({"threshold", std::to_string(percent)});
    details.push_back({"min", low});
    details.push_back({"max", high});
    return {"Errors on " + portText(ref) + " over " + std::to_string(percent) +
                " % of the packets for " + holdText(hold) + " (min. " + low + " %, max. " + high +
                " %)",
            std::move(details)};
}

}  // namespace

ErrorRateRule::ErrorRateRule(Context& context, ModuleStatus& status) : Rule(context, status) {
    input_released_ = context.core.bus.subscribe<InputReleased>(
        [this](const InputReleased& released) { onInputReleased(released); });
}

void ErrorRateRule::onInputReleased(const InputReleased& released) {
    std::erase_if(errors_,
                  [&](const auto& entry) { return inputOf(entry.first) == released.input; });
}

void ErrorRateRule::configure(OptionReader& options, const ModuleConfig& /*config*/) {
    enabled_ = options.flag("error_rate_enabled", true);
    const uint64_t percent = options.number("error_percent", 1, 100, 1);
    hold_ = options.hold("error_hold_min");
    if (!enabled_) {
        resolveOpen(context().core.alerts, kType);
        errors_.clear();
    }
    for (auto& [port, state] : errors_) {
        state.sustained.setHold(hold_);
        // A new threshold starts the hold again, the intervals before it were judged by the old
        // one. The counters stay, they are the baseline of the next interval.
        if (percent != percent_) {
            state.sustained.reset();
        }
    }
    percent_ = percent;
}

void ErrorRateRule::tick() {
    Core& core = context().core;
    const TimePoint now = context().clock.monotonicNow();
    const auto& ports = core.inventory.ports();
    std::erase_if(errors_, [&](const auto& entry) { return ports.find(entry.first) == nullptr; });
    if (!enabled_) {
        return;
    }
    ports.forEach([&](const PortRef& ref, const Port& port) {
        ErrorState& state = errors_.try_emplace(ref, hold_, kMaxTickGap).first->second;
        // Counters that were not refreshed since the previous tick say nothing, the alert stays.
        if (state.seen == port.last_seen) {
            return;
        }
        // After a gap in the observations the baseline is dropped, as at the first look.
        const bool gap = state.seen && port.last_seen - *state.seen > kMaxTickGap;
        const std::optional<Counters64> before = gap ? std::nullopt : state.last;
        state.last = port.counters;
        state.seen = port.last_seen;
        // The first look at a port, a gap, a new epoch and a counter that went back only set the
        // baseline.
        if (!before || port.counters.epoch != before->epoch ||
            errorsOf(port.counters) < errorsOf(*before) ||
            packetsOf(port.counters) < packetsOf(*before)) {
            return;
        }
        const uint64_t errors = errorsOf(port.counters) - errorsOf(*before);
        const uint64_t packets = packetsOf(port.counters) - packetsOf(*before);
        // An interval without packets has no share. The share is capped, the error counter can
        // grow faster than the packet counters.
        std::optional<double> share;
        if (packets > 0) {
            share = static_cast<double>(std::min<uint64_t>(errors * 100 / packets, 100));
        }
        const bool raw =
            errors >= kMinErrors && (!share || *share >= static_cast<double>(percent_));
        const std::optional<bool> changed = state.sustained.update(raw, share, now);
        if (const std::optional<bool> level = state.sustained.level()) {
            // The text names the run that settled the level, not the current interval.
            std::pair<std::string, Details> text;
            if (*level) {
                text = alertText(ref, state.sustained, percent_);
            }
            core.alerts.set(kType, ref, "", *level, std::move(text.first), std::move(text.second));
            if (changed == true) {
                countAlert(now);
            }
        }
    });
}

}  // namespace marmot
