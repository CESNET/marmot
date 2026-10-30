#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory_types.h"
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
/// The traffic rule reads the TrafficSample of the source `traffic`, the rate of each device from
/// conntrack. That is all the routed traffic of the device, not only what goes through the WAN.
/// - `device_traffic`: a device downloads or uploads at or above a threshold. There are three
///   levels, info, warning and critical, with a threshold for each direction in Mbit/s (from 1 to
///   100000, not set by default, a level and direction without one are off): the options
///   `device_download_info_mbps`, `device_download_warning_mbps`, `device_download_critical_mbps`
///   and the same three for `upload`. The user can set the same six for one device in its
///   annotation, each of which replaces the global one and falls back to it if not set. There is
///   no enable flag, with no threshold the rule does nothing, and an ignore rule on a device
///   silences it. Each level holds for `device_traffic_hold_min` (default: the hold time of the
///   configuration). A device has one alert, whose severity is the highest level that has
///   settled. A rise or a fall of the level changes the severity of the open alert, and the alert
///   remembers the highest one it reached. A device that is not in a sample had no traffic.
///
/// The Wi-Fi rule reads the RadioSample of the source `wifi`.
/// - `wifi_channel_overloaded`: the channel of a radio is busy for `wifi_busy_percent` (default
///   90, from 1 to 100) of the time or more. The key of the alert is the radio.
///
/// Each rule reports its settled level on every sample, and nothing while it is unknown.
///
/// The other rules have an enable flag in the module options (`wan_saturated_enabled`,
/// `wifi_enabled`, default 1) and a hold time in minutes (`wan_hold_min`, `wifi_hold_min`, default:
/// the hold time of the configuration). A disabled rule resolves what it reported.
class LoadRules final : public Module {
  public:
    std::string_view name() const override { return "load_rules"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override {
        return {AlertType::kWanSaturated, AlertType::kDeviceTraffic,
                AlertType::kWifiChannelOverloaded};
    }

  private:
    /// The most devices and radios that are followed.
    static constexpr size_t kMaxFollowed = 256;

    /// The longest time between two samples of a rule, three times the interval of its source
    /// (the analyzers do not see the constants of the sources). The WanSample comes with a dump of
    /// the source `links`, every minute.
    static constexpr Duration kMaxWanGap = 3 * std::chrono::seconds{60};
    /// The TrafficSample comes with the dump of the source `traffic`, every 60 seconds.
    static constexpr Duration kMaxTrafficGap = 3 * std::chrono::seconds{60};
    /// The RadioSample comes with the poll of the source `wifi`, every 10 seconds.
    static constexpr Duration kMaxRadioGap = 3 * std::chrono::seconds{10};

    /// One direction of the WAN.
    struct Direction {
        /// Creates a direction that is called @p direction_name and reads @p direction_rate.
        Direction(std::string_view direction_name, double WanSample::* direction_rate)
            : name(direction_name), rate(direction_rate), sustained(Duration{}, kMaxWanGap) {}

        std::string_view name;     ///< The key of its alert.
        double WanSample::* rate;  ///< The rate of the WAN in this direction.
        uint64_t bytes_per_s = 0;  ///< The speed of the WAN, 0 if not set.
        Sustained sustained;       ///< Holds the saturation, for wan_saturated.
    };

    /// The levels of the traffic rule, the index is the level.
    static constexpr size_t kLevels = 3;

    /// The thresholds of the traffic rule in Mbit/s, 0 if not set, in the order of kTrafficFields:
    /// download then upload, each info, warning, critical.
    using TrafficMbps = std::array<uint64_t, kTrafficFields.size()>;

    /// What the traffic rule follows of one device.
    struct TrafficEntry {
        /// Creates an entry whose levels hold for @p hold.
        explicit TrafficEntry(Duration hold)
            : levels{Sustained(hold, kMaxTrafficGap), Sustained(hold, kMaxTrafficGap),
                     Sustained(hold, kMaxTrafficGap)} {}

        std::array<Sustained, kLevels> levels;  ///< Holds the raw level of each level.
    };

    /// Reads the options and resolves what the disabled rules reported.
    void applyConfig(const ModuleConfig& config);
    /// Handles the rates of a dump.
    void onWan(const WanSample& sample);
    /// Handles the rates of a dump for the traffic rule.
    void onTraffic(const TrafficSample& sample);
    /// Takes the rates @p rx and @p tx of the device @p mac for the traffic rule.
    void checkDevice(const MacAddr& mac, double rx, double tx);
    /// Reports the alert of the device with the severity of the highest settled level of @p entry,
    /// or as not active if there is none, on every sample. Does nothing while a level above the
    /// active one is still unknown. @p before is the
    /// active level before this sample.
    void reportDevice(const MacAddr& mac, const TrafficEntry& entry, double rx, double tx,
                      const TrafficMbps& mbps, std::optional<size_t> before);
    /// Returns the highest level of @p entry that settled on, if any.
    static std::optional<size_t> activeLevel(const TrafficEntry& entry);
    /// Handles the load of the channel of a radio.
    void onRadio(const RadioSample& sample);

    Context* context_ = nullptr;     ///< Set while running.
    Subscription wan_;               ///< The subscription to WanSample.
    Subscription traffic_;           ///< The subscription to TrafficSample.
    Subscription radio_;             ///< The subscription to RadioSample.
    bool saturated_enabled_ = true;  ///< Option `wan_saturated_enabled`.
    bool wifi_enabled_ = true;       ///< Option `wifi_enabled`.
    uint64_t wan_percent_ = 95;      ///< Option `wan_percent`.
    uint64_t busy_percent_ = 90;     ///< Option `wifi_busy_percent`.
    Duration wifi_hold_{};           ///< Option `wifi_hold_min`.
    /// The download and the upload.
    std::array<Direction, 2> directions_{Direction("download", &WanSample::rx_bytes_per_s),
                                         Direction("upload", &WanSample::tx_bytes_per_s)};
    TrafficMbps traffic_mbps_{};  ///< The global thresholds of the traffic rule.
    Duration traffic_hold_{};     ///< Option `device_traffic_hold_min`.
    /// The devices that may have an alert, at most kMaxFollowed. An entry is dropped when all its
    /// levels settled as off.
    std::map<MacAddr, TrafficEntry> devices_;
    /// The radios, at most kMaxFollowed.
    std::map<std::string, Sustained> radios_;
    std::string wan_interface_;  ///< Option `wan_interface` of the configuration.
    ModuleStatus status_;        ///< What status() returns, with the counter alerts.
};

}  // namespace marmot
