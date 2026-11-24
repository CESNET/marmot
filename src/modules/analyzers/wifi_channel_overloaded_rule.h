#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/sustained.h"

namespace marmot {

/// The rule `wifi_channel_overloaded` of `load_rules`: the channel of a radio is busy.
///
/// The rule reads the RadioSample of the source `wifi`. The channel of a radio is busy for
/// `wifi_busy_percent` (default 90, from 1 to 100) of the time or more. The key of the alert is
/// the radio. The summary names the threshold, the hold time and the lowest and highest busy time
/// of the run that settled the alert, rounded down. A new threshold starts the hold again. The rule
/// has the enable flag `wifi_channel_overloaded_enabled` (default 1) and the hold time
/// `wifi_channel_overloaded_hold_min` in minutes (default: the hold time of the configuration), and
/// when disabled it resolves what it reported.
class WifiChannelOverloadedRule final : public Rule {
  public:
    /// The type the rule raises.
    static constexpr AlertType kType = AlertType::kWifiChannelOverloaded;

    /// Subscribes to the events of the rule. @p context and @p status must outlive the rule,
    /// which counts in @p status.
    WifiChannelOverloadedRule(Context& context, ModuleStatus& status);

    /// Reads the options of the rule from @p options, and resolves what the rule reported if it
    /// is disabled. @p config is not used.
    void configure(OptionReader& options, const ModuleConfig& config) override;

  private:
    /// The most radios that are followed.
    static constexpr size_t kMaxRadios = 256;

    /// The longest time between two samples, three times the interval of its source (the
    /// analyzers do not see the constants of the sources). The RadioSample comes with the poll of
    /// the source `wifi`, every 10 seconds.
    static constexpr Duration kMaxRadioGap = 3 * std::chrono::seconds{10};

    /// Handles the load of the channel of a radio.
    void onRadio(const RadioSample& sample);
    /// Drops the radios if the radio samples were released, so that the first fresh sample of a
    /// radio starts a hold.
    void onInputReleased(const InputReleased& released);

    bool enabled_ = true;         ///< Option `wifi_channel_overloaded_enabled`.
    uint64_t busy_percent_ = 90;  ///< Option `wifi_busy_percent`.
    Duration hold_{};             ///< Option `wifi_channel_overloaded_hold_min`.
    /// The radios, at most kMaxRadios.
    std::map<std::string, Sustained> radios_;
    Subscription radio_;           ///< The subscription to RadioSample.
    Subscription input_released_;  ///< The subscription to InputReleased.
};

}  // namespace marmot
