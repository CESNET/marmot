#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>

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
/// A device downloads or uploads at or above a threshold. There are three levels, info, warning
/// and critical, with a threshold for each direction in Mbit/s (from 1 to 100000, not set by
/// default, a level and direction without one are off): the options
/// `device_download_info_mbps`, `device_download_warning_mbps`, `device_download_critical_mbps`
/// and the same three for `upload`. The user can set the same six for one device in its
/// annotation, each of which replaces the global one and falls back to it if not set. There is
/// no enable flag, with no threshold the rule does nothing, and an ignore rule on a device
/// silences it. Each level holds for `device_traffic_hold_min` (default: the hold time of the
/// configuration). A device has one alert, whose severity is the highest level that has
/// settled. A rise or a fall of the level changes the severity of the open alert, and the alert
/// remembers the highest one it reached. A device that is not in a sample had no traffic.
class DeviceTrafficRule final : public Rule {
  public:
    static constexpr AlertType kType = AlertType::kDeviceTraffic;  ///< The type the rule raises.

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

    /// The levels of the rule, the index is the level.
    static constexpr size_t kLevels = 3;

    /// The thresholds in Mbit/s, 0 if not set, in the order of kTrafficFields: download then
    /// upload, each info, warning, critical.
    using TrafficMbps = std::array<uint64_t, kTrafficFields.size()>;

    /// What the rule follows of one device.
    struct TrafficEntry {
        /// Creates an entry whose levels hold for @p hold.
        explicit TrafficEntry(Duration hold)
            : levels{Sustained(hold, kMaxTrafficGap), Sustained(hold, kMaxTrafficGap),
                     Sustained(hold, kMaxTrafficGap)} {}

        std::array<Sustained, kLevels> levels;  ///< Holds the raw level of each level.
    };

    /// Handles the rates of a dump.
    void onTraffic(const TrafficSample& sample);
    /// Drops the devices if the traffic samples were released, so that the first fresh sample
    /// of a device starts a hold.
    void onInputReleased(const InputReleased& released);
    /// Takes the rates @p rx and @p tx of the device @p mac.
    void checkDevice(const MacAddr& mac, double rx, double tx);
    /// Reports the alert of the device with the severity of the highest settled level of @p entry,
    /// or as not active if there is none, on every sample. Does nothing while a level above the
    /// active one is still unknown. @p before is the active level before this sample.
    void reportDevice(const MacAddr& mac, const TrafficEntry& entry, double rx, double tx,
                      const TrafficMbps& mbps, std::optional<size_t> before);
    /// Returns the highest level of @p entry that settled on, if any.
    static std::optional<size_t> activeLevel(const TrafficEntry& entry);

    TrafficMbps mbps_{};  ///< The global thresholds.
    Duration hold_{};     ///< Option `device_traffic_hold_min`.
    /// The devices that may have an alert, at most kMaxDevices. An entry is dropped when all its
    /// levels settled as off.
    std::map<MacAddr, TrafficEntry> devices_;
    Subscription traffic_;         ///< The subscription to TrafficSample.
    Subscription input_released_;  ///< The subscription to InputReleased.
};

}  // namespace marmot
