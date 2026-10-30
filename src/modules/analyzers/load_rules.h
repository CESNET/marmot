#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "modules/analyzers/sustained.h"

namespace marmot {

/// The analyzer `load_rules`: alerts about how busy the WAN and the Wi-Fi channels are.
///
/// The WAN rule reads the WanSample of the source `links`, the rate of the L3 device of the
/// interface that the main option `wan_interface` names (default `wan`). Only that interface
/// counts, a second WAN or a `wan6` on a device of its own is ignored. It needs the speed of the
/// WAN in the options `wan_download_mbps` and `wan_upload_mbps` (from 1 to 100000, not set by
/// default). A direction without a speed is not evaluated, so without any speed the rule stays
/// silent.
/// - `wan_saturated`: a direction carries `wan_percent` (default 95, from 1 to 100) of its speed
///   or more. The key of the alert is `download` or `upload`, the subject is the WAN interface.
///   When the option `wan_interface` changes, the alerts of the old interface are resolved.
///
/// The Wi-Fi rule reads the RadioSample of the source `wifi`.
/// - `wifi_channel_overloaded`: the channel of a radio is busy for `wifi_busy_percent` (default
///   90, from 1 to 100) of the time or more. The key of the alert is the radio.
///
/// Each rule has an enable flag in the module options (`wan_saturated_enabled`, `wifi_enabled`,
/// default 1) and a hold time in minutes (`wan_hold_min`, `wifi_hold_min`, default: the hold time
/// of the configuration). A disabled rule resolves what it reported.
class LoadRules final : public Module {
  public:
    std::string_view name() const override { return "load_rules"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override {
        return {AlertType::kWanSaturated, AlertType::kWifiChannelOverloaded};
    }

  private:
    /// The most radios that are followed.
    static constexpr size_t kMaxFollowed = 256;

    /// One direction of the WAN.
    struct Direction {
        /// Creates a direction that is called @p direction_name and reads @p direction_rate.
        Direction(std::string_view direction_name, double WanSample::* direction_rate)
            : name(direction_name), rate(direction_rate), sustained(Duration{}) {}

        std::string_view name;     ///< The key of its alert.
        double WanSample::* rate;  ///< The rate of the WAN in this direction.
        uint64_t bytes_per_s = 0;  ///< The speed of the WAN, 0 if not set.
        Sustained sustained;       ///< Holds the saturation, for wan_saturated.
    };

    /// Reads the options and resolves what the disabled rules reported.
    void applyConfig(const ModuleConfig& config);
    /// Handles the rates of a dump.
    void onWan(const WanSample& sample);
    /// Handles the load of the channel of a radio.
    void onRadio(const RadioSample& sample);

    Context* context_ = nullptr;     ///< Set while running.
    Subscription wan_;               ///< The subscription to WanSample.
    Subscription radio_;             ///< The subscription to RadioSample.
    bool saturated_enabled_ = true;  ///< Option `wan_saturated_enabled`.
    bool wifi_enabled_ = true;       ///< Option `wifi_enabled`.
    uint64_t wan_percent_ = 95;      ///< Option `wan_percent`.
    uint64_t busy_percent_ = 90;     ///< Option `wifi_busy_percent`.
    Duration wifi_hold_{};           ///< Option `wifi_hold_min`.
    /// The download and the upload.
    std::array<Direction, 2> directions_{Direction("download", &WanSample::rx_bytes_per_s),
                                         Direction("upload", &WanSample::tx_bytes_per_s)};
    /// The radios, at most kMaxFollowed.
    std::map<std::string, Sustained> radios_;
    std::string wan_interface_;  ///< Option `wan_interface` of the configuration.
    ModuleStatus status_;        ///< What status() returns, with the counter alerts.
};

}  // namespace marmot
