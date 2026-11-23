#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/sustained.h"

namespace marmot {

/// The rule `wan_saturated` of `load_rules`: a direction of the WAN is nearly full.
///
/// The rule reads the WanSample of the source `links`, the rate of the L3 device of the
/// interface that the main option `wan_interface` names (default `wan`). Only that interface
/// counts, a second WAN or a `wan6` on a device of its own is ignored. It needs the speed of the
/// WAN in the options `wan_download_mbps` and `wan_upload_mbps` (from 1 to 100000, not set by
/// default). A direction without a speed is not evaluated, so without any speed the rule stays
/// silent. A direction carries `wan_percent` (default 95, from 1 to 100) of its speed or more.
/// The key of the alert is `download` or `upload`, the subject is the WAN interface. When the
/// option `wan_interface` changes, the alerts of the old interface are resolved. The rule has the
/// enable flag `wan_saturated_enabled` (default 1) and the hold time `wan_saturated_hold_min` in
/// minutes (default: the hold time of the configuration), and when disabled it resolves what it
/// reported.
class WanSaturatedRule final : public Rule {
  public:
    static constexpr AlertType kType = AlertType::kWanSaturated;  ///< The type the rule raises.

    /// Subscribes to the events of the rule. @p context and @p status must outlive the rule,
    /// which counts in @p status.
    WanSaturatedRule(Context& context, ModuleStatus& status);

    /// Reads the options of the rule from @p options and the WAN interface from @p config. It
    /// resolves the alerts of any other interface, and what the rule reported for a direction
    /// that is not evaluated.
    void configure(OptionReader& options, const ModuleConfig& config) override;

  private:
    /// The longest time between two samples, three times the interval of its source (the
    /// analyzers do not see the constants of the sources). The WanSample comes with a dump of the
    /// source `links`, every minute.
    static constexpr Duration kMaxWanGap = 3 * std::chrono::seconds{60};

    /// What made a direction qualify, the share of the speed that it was computed from.
    struct WanReading {
        double percent;        ///< The share of the speed in percent.
        uint64_t bytes_per_s;  ///< The speed of the WAN then.
    };

    /// Returns the reading of the run with the lower share, which held the level.
    static WanReading lowest(const WanReading& kept, const WanReading& sample) {
        return sample.percent < kept.percent ? sample : kept;
    }

    /// One direction of the WAN.
    struct Direction {
        /// Creates a direction that is called @p direction_name and reads @p direction_rate.
        Direction(std::string_view direction_name, double WanSample::* direction_rate)
            : name(direction_name),
              rate(direction_rate),
              sustained(Duration{}, kMaxWanGap, lowest) {}

        std::string_view name;                   ///< The key of its alert.
        double WanSample::* rate;                ///< The rate of the WAN in this direction.
        uint64_t bytes_per_s = 0;                ///< The speed of the WAN, 0 if not set.
        SustainedReading<WanReading> sustained;  ///< Holds the saturation and its reading.
    };

    /// Handles the rates of a dump.
    void onWan(const WanSample& sample);
    /// Forgets the levels, the holds and the readings of the directions if the router links were
    /// released, so that the first fresh sample starts a hold.
    void onInputReleased(const InputReleased& released);

    bool enabled_ = true;    ///< Option `wan_saturated_enabled`.
    uint64_t percent_ = 95;  ///< Option `wan_percent`.
    Duration wan_hold_{};    ///< Option `wan_saturated_hold_min`.
    /// The download and the upload.
    std::array<Direction, 2> directions_{Direction("download", &WanSample::rx_bytes_per_s),
                                         Direction("upload", &WanSample::tx_bytes_per_s)};
    std::string wan_interface_;    ///< Option `wan_interface` of the configuration.
    Subscription wan_;             ///< The subscription to WanSample.
    Subscription input_released_;  ///< The subscription to InputReleased.
};

}  // namespace marmot
