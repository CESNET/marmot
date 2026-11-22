#include "modules/analyzers/error_rate_rule.h"

#include <chrono>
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

/// Returns @p interval in whole seconds.
int64_t secondsOf(Duration interval) {
    return std::chrono::round<std::chrono::seconds>(interval).count();
}

/// Returns @p interval as text, as exact as the details: "45 s", "2 min" or "1 min 30 s".
std::string intervalText(Duration interval) {
    const int64_t seconds = secondsOf(interval);
    if (seconds < 60) {
        return std::to_string(seconds) + " s";
    }
    std::string text = std::to_string(seconds / 60) + " min";
    if (seconds % 60 != 0) {
        text += " " + std::to_string(seconds % 60) + " s";
    }
    return text;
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
    percent_ = options.number("error_percent", 1, 100, 1);
    hold_ = options.hold("error_hold_min");
    if (!enabled_) {
        resolveOpen(context().core.alerts, kType);
        errors_.clear();
    }
    for (auto& [port, state] : errors_) {
        state.sustained.setHold(hold_);
    }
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
        const Duration interval = state.seen ? port.last_seen - *state.seen : Duration{};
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
        std::optional<ErrorReading> qualifying;
        if (errors >= kMinErrors && errors * 100 >= percent_ * packets) {
            qualifying = ErrorReading{.errors = errors, .packets = packets, .interval = interval};
        }
        const std::optional<bool> changed = state.sustained.update(qualifying, now);
        if (const std::optional<bool> level = state.sustained.level()) {
            // The text is the reading that qualified, which may be older than this sample.
            std::string summary;
            Details details = portDetails(ref);
            if (const auto& reading = state.sustained.reading(); *level && reading) {
                summary = std::to_string(reading->errors) + " errors and " +
                          std::to_string(reading->packets) + " packets on " + portText(ref) +
                          " over " + intervalText(reading->interval);
                details.push_back({"errors", std::to_string(reading->errors)});
                details.push_back({"packets", std::to_string(reading->packets)});
                details.push_back({"seconds", std::to_string(secondsOf(reading->interval))});
            }
            core.alerts.set(kType, ref, "", *level, std::move(summary), std::move(details));
            if (changed == true) {
                countAlert(now);
            }
        }
    });
}

}  // namespace marmot
