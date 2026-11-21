#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/input.h"
#include "core/module.h"
#include "core/series.h"
#include "snmp/poller.h"
#include "snmp/snapshot.h"
#include "snmp/targets.h"

namespace marmot::snmp {

/// Polls managed switches with SNMPv2c and tells the Inventory what they report.
///
/// The switches are the sections `snmp_target` of the configuration (see readTargets()), which
/// the daemon hands over at start and on reload. For each there is a Poller. The module reports
/// every finished poll:
///
///  - The switch with the name it reports (the name stays while a poll does not give one), and
///    each Ethernet port with its link state, counters and LLDP neighbor.
///  - The attachment of the devices that the Inventory knows already, from the FDB of the switch.
///    SNMP enriches the devices and discovers none. A port that carries the MAC address of the
///    router (the L3 netdev of a monitored network) or the bridge address of another polled
///    switch is an uplink, and gets no attachment. A poll with a cut or failed FDB gives none.
///  - The alert `switch_unreachable` of the switch: active when a request ran out of its tries,
///    resolved by the next poll that works. A poll that fails in another way, a column that is
///    missing or a poll over its deadline never makes a switch unreachable.
///  - The series `<switch>/<port>/rx` and `<switch>/<port>/tx` in bytes per second over the real
///    time between two polls, for at most kMaxSeriesPorts ports of a switch. The first poll, a
///    restart of the switch, a counter that went back and a gap of more than three intervals only
///    set the baseline. The series of a port that did not report for a day (the window of the
///    longest tier) is dropped, so that a port that is gone does not keep a place.
///
/// A restart of the switch is found from its uptime: when the time of its boot (now minus the
/// uptime) moves later by more than kRestartSlack since the previous poll that worked, the epoch
/// of its counters increases, so that nobody compares the counters of two runs.
///
/// A target that is removed from the configuration, or whose address changes, is removed from the
/// Inventory with its ports and alerts. So is a switch that the Inventory or an open alert knows
/// but the configuration does not, at start and on reload. A change of the community, port or
/// interval keeps the state.
///
/// Until another switch had its first poll that worked, the uplink towards it cannot be told, so
/// the first poll may attach the devices behind it to that port. The next poll corrects it.
class SnmpModule final : public Module {
  public:
    /// The most ports of a switch that have series.
    static constexpr size_t kMaxSeriesPorts = 128;

    /// How long a port may not report before its series is dropped, the span of the longest tier
    /// of defaultTiers().
    static constexpr std::chrono::hours kSeriesWindow{24};

    /// How far the boot time of a switch may move later before it counts as a restart.
    static constexpr std::chrono::seconds kRestartSlack{10};

    /// Reads the MAC addresses of the router from the netdevs under @p sysfs. Tests pass a
    /// directory of their own, and shorter times.
    explicit SnmpModule(std::string sysfs = "/sys", const PollTimes& times = {})
        : sysfs_(std::move(sysfs)), times_(times) {}

    /// Returns the name of the module and of its configuration section.
    std::string_view name() const override { return "snmp"; }

    /// Starts polling the switches of the configuration, or returns why it cannot.
    std::expected<void, std::string> start(Context& context) override;

    /// Applies the switches of the changed configuration.
    void reload(const ModuleConfig& config) override;

    /// Stops polling and destroys the pollers.
    void stop() override;

    /// Returns the state, the last poll that worked, what is wrong and the counters.
    ModuleStatus status() const override;

    /// Returns the section type of the switches, `snmp_target`.
    std::vector<std::string> sectionTypes() const override { return {"snmp_target"}; }

    /// Returns the alert type of an unreachable switch, the only one that the module raises.
    std::vector<AlertType> alertTypes() const override { return {AlertType::kSwitchUnreachable}; }

    /// Returns the input of the switch ports and of the attachments to them, which it provides.
    std::vector<Input> inputs() const override { return {Input::kSwitchLinks}; }

    /// Returns the ids of the series of all the ports of all switches.
    std::vector<std::string> seriesIds() const override;

    /// Returns the series with the id `<switch>/<port>/rx` or `/tx`, or nullptr.
    const Series* series(std::string_view id) const override;

  private:
    /// The bytes of a port at one poll.
    struct Traffic {
        TimePoint time;         ///< When the poll was applied.
        uint32_t epoch = 0;     ///< The epoch of the counters of the switch then.
        uint64_t rx_bytes = 0;  ///< Received bytes.
        uint64_t tx_bytes = 0;  ///< Sent bytes.
    };

    /// The series of a port and the sample that the next rate starts from.
    struct PortSeries {
        Series rx;                    ///< Received bytes per second.
        Series tx;                    ///< Sent bytes per second.
        std::optional<Traffic> last;  ///< The reference of the next rate, none after a restart.
    };

    /// A switch that is polled.
    struct Managed {
        Target target;                      ///< The configuration.
        std::unique_ptr<Poller> poller;     ///< Polls the switch.
        std::string sys_name;               ///< The latest name it reported.
        uint32_t epoch = 0;                 ///< Increases at each restart of the switch.
        std::optional<TimePoint> boot;      ///< When it booted, by the last poll that worked.
        std::optional<MacAddr> bridge_mac;  ///< Its bridge address, by the last poll that worked.
        bool unreachable = false;           ///< Whether the latest poll ran out of tries.
        std::vector<std::string> notes;     ///< What was wrong with the latest poll.
        std::map<std::string, PortSeries> ports;  ///< The series by port name.
    };

    /// Adds the counters of the poller of @p managed to those of the pollers that are gone.
    void retire(const Managed& managed);

    /// Reads the sections of @p config and starts, changes and stops the pollers to match.
    void applyTargets(const ModuleConfig& config);

    /// Removes from the Inventory the switches that it or an open alert knows, but not @p wanted.
    void removeUnconfigured(const std::set<std::string>& wanted);

    /// Starts to poll @p target, or tells why it cannot.
    void addSwitch(const Target& target);

    /// Handles the end of a poll of the switch @p id.
    void onPoll(const std::string& id, const PollOutcome& outcome);

    /// Reports what a poll that worked found.
    void applyResult(Managed& managed, const PollResult& result);

    /// Drops the series of the ports of @p managed that did not report for kSeriesWindow.
    void dropOldSeries(Managed& managed);

    /// Reports the ports of @p result, and adds their rates to the series.
    void reportPorts(Managed& managed, const PollResult& result);

    /// Adds the bytes per second of @p port since the previous poll to its series.
    void addRates(Managed& managed, const PortData& port);

    /// Attaches the known devices of the FDB of @p result to the ports of @p managed.
    void attachDevices(const Managed& managed, const PollResult& result);

    /// Returns the MAC addresses that tell an uplink: the router's, and the bridge addresses of
    /// the switches but @p except.
    std::set<MacAddr> uplinkMacs(const std::string& except) const;

    /// Returns the MAC addresses of the L3 netdevs of the monitored networks.
    std::set<MacAddr> routerMacs() const;

    std::string sysfs_;                          ///< Holds `class/net`.
    PollTimes times_;                            ///< The times of the pollers.
    Context* context_ = nullptr;                 ///< Set between start() and stop().
    std::map<std::string, Managed> switches_;    ///< The polled switches by id.
    std::vector<std::string> warnings_;          ///< What is wrong with the configuration.
    ClientCounters retired_;                     ///< The counters of the pollers that are gone.
    uint64_t polls_ = 0;                         ///< Polls that worked.
    uint64_t poll_failures_ = 0;                 ///< Polls that ended in another way.
    ModuleState state_ = ModuleState::kStopped;  ///< Between start() and stop().
    std::optional<TimePoint> last_data_;         ///< When the latest poll that worked ended.
};

}  // namespace marmot::snmp
