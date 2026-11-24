#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/sustained.h"

namespace marmot {

/// The rule `device_traffic` of `load_rules`: a device moves a lot of traffic.
///
/// The rule reads the TrafficSample of the source `traffic`, the rate of each device from
/// conntrack. That is all the routed traffic of the device, not only what goes through the WAN.
/// A device downloads or uploads at or above a threshold in whole Mbit/s (from 1 to 100000, not
/// set by default, a direction without one is off): the options `device_download_mbps` and
/// `device_upload_mbps`. The user can set the same two for one device in its annotation, each of
/// which replaces the global one and falls back to it if not set. The severity of the alerts is
/// the option `device_traffic_severity` (`info`, `warning` or `critical`, default `warning`) and
/// the same setting of the annotation. It is fixed when an alert opens, a changed setting applies
/// to the next alert. There is no enable flag, with no threshold the rule does nothing, and an
/// ignore rule on a device silences it. A direction holds for `device_traffic_hold_min` (default:
/// the hold time of the configuration). A device has one alert per direction, with the key
/// `download` or `upload`, whose summary names the threshold, the hold time and the lowest and
/// highest rate of the run that settled it. A new threshold of a direction starts its hold again,
/// and a direction that has none any more closes its alert as untracked. A changed threshold,
/// global or of a device, takes effect on the next traffic sample. A device that is not in a
/// sample had no traffic.
class DeviceTrafficRule final : public Rule {
  public:
    static constexpr AlertType kType = AlertType::kDeviceTraffic;  ///< The type the rule raises.
    /// The rule has no enable flag.
    static constexpr RuleFlag kFlag = RuleFlag::kNone;

    /// Subscribes to the events of the rule and follows the devices that have an open alert of
    /// the last run, so that the first settled level resolves it. @p context and @p status must
    /// outlive the rule, which counts in @p status.
    DeviceTrafficRule(Context& context, ModuleStatus& status);

    /// Reads the options of the rule from @p options and sets the hold of the devices that are
    /// followed. @p config is not used.
    void configure(OptionReader& options, const ModuleConfig& config) override;

  private:
    /// The most devices that are followed.
    static constexpr size_t kMaxDevices = 256;

    /// The longest time between two samples, three times the interval of its source (the
    /// analyzers do not see the constants of the sources). The TrafficSample comes with the dump
    /// of the source `traffic`, every 60 seconds.
    static constexpr Duration kMaxTrafficGap = 3 * std::chrono::seconds{60};

    /// The directions of a device, the index of an array that has one item for each.
    enum Direction : uint8_t { kDownload, kUpload, kDirections };

    /// The thresholds in Mbit/s of the directions, 0 if not set.
    using TrafficMbps = std::array<uint64_t, kDirections>;

    /// What the rule follows of one device.
    struct TrafficEntry {
        /// Creates an entry whose directions hold for @p hold.
        explicit TrafficEntry(Duration hold)
            : directions{Sustained(hold, kMaxTrafficGap), Sustained(hold, kMaxTrafficGap)} {}

        std::array<Sustained, kDirections> directions;  ///< Holds the traffic of each direction.
        TrafficMbps mbps{};  ///< The threshold that each direction was last judged by.
    };

    /// Handles the rates of a dump.
    void onTraffic(const TrafficSample& sample);
    /// Drops the devices if the traffic samples were released, so that the first fresh sample
    /// of a device starts a hold.
    void onInputReleased(const InputReleased& released);
    /// Takes the rates @p rx and @p tx of the device @p mac.
    void checkDevice(const MacAddr& mac, double rx, double tx);
    /// Takes the whole Mbit/s @p rate of @p direction of the device @p mac, which @p entry
    /// follows, judged by the threshold @p mbps, and reports the alert of the direction with
    /// @p severity on its opening. Does nothing for the level until it settles.
    void checkDirection(const MacAddr& mac, TrafficEntry& entry, Direction direction, uint64_t mbps,
                        uint64_t rate, Severity severity);

    TrafficMbps mbps_{};                      ///< The global thresholds.
    Severity severity_ = Severity::kWarning;  ///< Option `device_traffic_severity`.
    Duration hold_{};                         ///< Option `device_traffic_hold_min`.
    /// The devices that may have an alert, at most kMaxDevices. An entry is dropped when both
    /// its directions settled as off.
    std::map<MacAddr, TrafficEntry> devices_;
    Subscription traffic_;         ///< The subscription to TrafficSample.
    Subscription input_released_;  ///< The subscription to InputReleased.
};

}  // namespace marmot
