#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/subject.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/sustained.h"

namespace marmot {

/// The rule `error_rate` of `link_rules`: a port counts many errors.
///
/// A port counts errors on `error_percent` (default 1, from 1 to 100) of its packets and at least
/// 10 errors per minute, held for `error_hold_min` (default: the hold time of the configuration).
/// Only counters that were refreshed since the previous tick count. While the source is silent
/// the alert stays as it is, and after a gap of more than three minutes the counters only set a
/// new baseline. The tick reports the rate of each port, the level that holds as active and the
/// one that does not as cleared, with the counts and the interval of the last observation that
/// qualified. The rule has the enable flag `error_rate_enabled` (default 1),
/// and when disabled it resolves what it reported. It drops the counters of the ports whose input
/// was released (InputReleased).
class ErrorRateRule final : public Rule {
  public:
    static constexpr AlertType kType = AlertType::kErrorRate;  ///< The type the rule raises.

    /// Creates the rule. @p context and @p status must outlive the rule, which counts in
    /// @p status.
    ErrorRateRule(Context& context, ModuleStatus& status);

    /// Reads the options of the rule from @p options and gives the new hold time to the ports
    /// that are counted. It resolves what the rule reported if it is disabled. @p config is not
    /// used.
    void configure(OptionReader& options, const ModuleConfig& config) override;

    /// Looks at the error counters of the ports and forgets the ports that left the Inventory.
    /// Does nothing more while the rule is disabled.
    void tick() override;

  private:
    /// Forgets the counters of the ports of the input that was released.
    void onInputReleased(const InputReleased& released);

    /// What made a port qualify, the counts of its counters and the time they were counted over.
    struct ErrorReading {
        uint64_t errors;    ///< The errors counted.
        uint64_t packets;   ///< The packets counted.
        Duration interval;  ///< Between the two observations of the counters.
    };

    /// What the tick knows about the counters of a port.
    struct ErrorState {
        /// Creates the state of a port whose rate holds for @p hold, with ticks that are at most
        /// @p max_gap apart.
        explicit ErrorState(Duration hold, Duration max_gap) : sustained(hold, max_gap) {}

        std::optional<Counters64> last;  ///< Counters at the previous observation.
        std::optional<TimePoint> seen;   ///< When the port was last seen at that observation.
        SustainedReading<ErrorReading> sustained;  ///< Holds the raw level and its reading.
    };

    bool enabled_ = true;                       ///< Option `error_rate_enabled`.
    uint64_t percent_ = 1;                      ///< Option `error_percent`.
    Duration hold_ = std::chrono::minutes{15};  ///< Option `error_hold_min`.
    /// The counters and the raw level of each port, pruned by the tick.
    std::map<PortRef, ErrorState> errors_;
    Subscription input_released_;  ///< The subscription to InputReleased.
};

}  // namespace marmot
