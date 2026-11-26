#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/module.h"
#include "core/timer.h"
#include "flows/blocklists.h"
#include "flows/flow_pump.h"
#include "flows/flow_reader.h"
#include "flows/flow_stats.h"
#include "flows/scan_detector.h"
#include "openwrt/blob.h"
#include "openwrt/child_process.h"
#include "openwrt/helper_process.h"
#include "openwrt/http_client.h"
#include "openwrt/http_helper.h"

namespace marmot::flows {

/// Learns open ports, SSH banners and mDNS names from the flows that ipfixprobe exports.
///
/// It also keeps the ipfixprobe profile that produces the flows in step with the networks that
/// Marmot monitors, and disables it when none is left. It runs a helper script for that, one run at
/// a time, at start, on reload, when an interface goes up or down and every kSyncInterval. The
/// helper changes nothing when the profile is as wanted, so the module does not remember what it
/// applied, and a profile that was deleted or changed by somebody else is repaired at the next
/// tick. The interface events cover the start of the daemon, when the netdevs are not known yet,
/// and make the timer fire at once, so that all the interfaces of a netifd dump are in before the
/// helper runs. A change during a run, or one that comes without an event, is applied at the end
/// of the run or at the next tick. A failed run is shown in the status and tried again at the next
/// tick, with an option that makes the helper reload ipfixprobe even if the profile matches,
/// because the failure may be the reload after the commit of the profile. The first run after the
/// start does that too, as the daemon may have stopped between the two. The status also warns when
/// hardware flow offloading is on, because its packets do not reach the flow capture.
///
/// It raises the alert `scan` for a device that probes many ports of a host or one port on many
/// hosts (see ScanDetector). The subject is the MAC of the device, and the key is only the kind:
/// `ports` for many ports of one host, `hosts:inside` or `hosts:outside` for many hosts, as seen
/// from the monitored networks. So a scan over a whole network is one alert, not one for each
/// target, and the target, the location and the count of a finding are in the details of the
/// alert as it opened. The AlertManager folds every further finding with the same type, subject
/// and key within the window of the type (an hour) into the open alert, which raises its count
/// and moves its `last` to the latest finding. A scan that goes on is reported again by every
/// list that reaches its threshold, but not by a list that has not emptied since it reported, so
/// the count is the number of findings and not of probes. The thresholds are the options
/// `scan_ports` (default 50), `scan_hosts_inside` (10) and `scan_hosts_outside` (30), each from 2
/// to 1000, and the status shows the counters `scan_findings` of the findings, folded or not,
/// and `scan_untracked` of the probes that the detector had no room for.
///
/// It downloads the IP blocklists that the sections `blocklist` name (see Blocklists) and raises
/// the alert `ioc_hit` when a device attempts a TCP connection to a listed address or sends other
/// traffic to one, or answers a TCP connection attempt from one (see Blocklists::match()). The
/// subject is the MAC of the device, the key is `<list id>:out` or `<list id>:in`, and the
/// severity is that of the list. The matcher gives one hit per device, list and direction for each
/// slice of flows, so the count of an alert is the number of slices that hit. The details of the
/// alert as it opened are `mac`, `list` (the name), `direction` (`out` or `in`), `peer`, `range`
/// (the prefix of the list), `protocol` (`TCP`, `UDP` or the number) and `port` (not for a
/// protocol without ports). The options `blocklist_max_entries` and `blocklist_max_kib` limit all
/// lists together, and the status shows the counters of Blocklists::counters(), and the lists that
/// are cut or failed in its message. The lists are downloaded through the helper of marmotd with an
/// HTTP client of the module, one at a time, from the tick of the module and when the WAN comes
/// up.
///
/// A device that leaves the Inventory (DeviceRemoved) is forgotten by the statistics and by the
/// scan detector at once, so that the same MAC address starts empty when it is seen again.
///
/// It keeps statistics of the traffic of the devices (see FlowStats) and adds them to the reply
/// of the `device` call, in the table `modules.flows`, as the member `stats` when there are any
/// for the device:
/// `{"since", "inside": {"records", "sent", "received", "packets_sent", "packets_received"},
/// "outside": {...}, "peers": [{"ip",
/// "names", "estimate", "error", "sent", "received", "records"}], "services": [{"protocol",
/// "port", "estimate", "error", "sent", "received", "records"}]}`. The times are epoch seconds,
/// and `since` is the start of an hour counted from the boot of the router, so it is not a round
/// hour of the clock. The bytes and packets are those of the device (`sent` by it, the peers and
/// services have no packet counts), `inside` and `outside` tell where the peers are, the lists hold
/// the 10 heaviest by `estimate`, and the figures are approximate (see FlowStats::Summary). The
/// status counter `stats_untracked` is the number of records that were not counted because all the
/// places for devices were taken by active ones.
///
/// The call `module_device` answers `{"current", "hours": [...]}`. The `current` is the start of
/// the hour that is running, in epoch seconds, and `hours` are the hours of the last 24 that hold
/// data, the newest first (an empty list for a device without statistics), so the newest one is
/// not always the current one. An hour is
/// `{"start", "inside", "outside", "peers", "services", "open_ports"}`, with `start` in epoch
/// seconds (the hours count from the boot of the router, so they are no round hours of the clock,
/// and so is `current`), `inside` and `outside` the exact totals (`records`, `sent`, `received`,
/// `packets_sent`, `packets_received`), and the tracked peers
/// (`ip`, `location`, which is `inside` or `outside` as the networks are monitored at the time
/// of the call, and the counters) and services (`protocol`, `port` and the counters), each with
/// `estimate`, `error`, `sent`, `received` and `records` and sorted by `estimate`. When the table
/// of an hour is full, `peers_min_estimate` or `services_min_estimate` is the smallest estimate in
/// it, and a key that is missing from the hour had at most that. There are no server names. The
/// `services` are what the device uses as a client, its `open_ports` are the TCP ports on which it
/// was the server in the hour, sorted, at most 32. The device is the server of the record and owns
/// the address (a link-local one too).
class FlowsModule final : public Module {
  public:
    /// The interface that ipfixprobe writes to, see the profile that the module sets up.
    static constexpr std::string_view kDefaultInterface = "u:marmot-flows";

    /// The script that sets up the ipfixprobe profile.
    static constexpr std::string_view kDefaultHelper = "/usr/libexec/marmot-flows-profile";

    /// The tool that asks ipfixprobe for the packets that its capture missed.
    static constexpr std::string_view kDefaultStatsProgram = "/bin/ubus";

    /// How often the profile and the offloading are checked.
    static constexpr std::chrono::seconds kSyncInterval{60};

    /// How long the tool that asks ipfixprobe may take, before it is killed.
    static constexpr std::chrono::seconds kStatsDeadline{10};

    /// The longest message of the status, in bytes.
    static constexpr size_t kMaxStatusBytes = 1024;

    /// The directory of the downloaded blocklists, in tmpfs.
    static constexpr std::string_view kDefaultBlocklistDirectory = "/var/run/marmot/blocklists";

    /// Reads from @p ifc_spec, a libtrap interface, runs the script @p helper and keeps the
    /// blocklists in @p blocklist_directory. It sends the downloads with @p transport, which must
    /// outlive the module, or with the helper of marmotd if there is none. Tests pass a file or a
    /// socket, a script, a directory, a transport, a program for the statistics of ipfixprobe and
    /// its deadline of their own.
    explicit FlowsModule(std::string ifc_spec = std::string(kDefaultInterface),
                         std::string helper = std::string(kDefaultHelper),
                         std::string blocklist_directory = std::string(kDefaultBlocklistDirectory),
                         HttpTransport* transport = nullptr,
                         std::string stats_program = std::string(kDefaultStatsProgram),
                         Duration stats_deadline = kStatsDeadline)
        : ifc_spec_(std::move(ifc_spec)),
          helper_(std::move(helper)),
          blocklist_directory_(std::move(blocklist_directory)),
          injected_transport_(transport),
          stats_program_(std::move(stats_program)),
          stats_deadline_(stats_deadline) {}

    /// Returns the name of the module and of its configuration section.
    std::string_view name() const override { return "flows"; }

    /// Starts the module, or returns why it cannot.
    std::expected<void, std::string> start(Context& context) override;

    /// Applies the new settings.
    void reload(const ModuleConfig& config) override;

    /// Stops the module.
    void stop() override;

    /// Returns the state, when flows were last processed and the counters.
    ModuleStatus status() const override;

    /// Returns the section type of the blocklists, `blocklist`.
    std::vector<std::string> sectionTypes() const override { return {"blocklist"}; }

    /// Returns the alert types of a scan and of a contact with a listed address.
    std::vector<AlertType> alertTypes() const override {
        return {AlertType::kScan, AlertType::kIocHit};
    }

    /// Adds the flow statistics of @p mac to @p reply, if there are any.
    void deviceDetail(const MacAddr& mac, BlobBuilder& reply) const override;

    /// Adds the hourly flow statistics of @p mac to @p reply, see the class comment.
    void deviceQuery(const MacAddr& mac, BlobBuilder& reply) const override;

  private:
    /// Returns the netdevs of the monitored networks, sorted, without duplicates.
    std::vector<std::string> monitoredDevices() const;

    /// Tells whether netifd reported yet, that is whether any interface has a known up state.
    ///
    /// Interfaces restored from the saved state have none, until netifd is asked.
    bool netifdReported() const;

    /// Runs the helper for the current netdevs, unless it runs already or netifd did not report.
    ///
    /// Without netdevs the helper disables the profile, which stops the capture on a network that
    /// went down.
    void syncProfile();

    /// Handles the end of the helper that was started for @p netdevs.
    ///
    /// After a success it runs the helper again at once only if the netdevs changed meanwhile.
    void onHelperExit(const std::vector<std::string>& netdevs, int status);

    /// Asks ipfixprobe for its capture totals, unless an earlier question is still open.
    ///
    /// The tool runs in a process of its own, so the loop never waits for ipfixprobe or ubusd.
    void queryCapture();

    /// Takes the dropped packets from @p answer, or forgets them if it holds no valid one.
    void onCaptureAnswer(const std::expected<std::string, std::string>& answer);

    /// Looks at the firewall configuration for hardware flow offloading.
    void checkOffloading();

    /// Reads the thresholds of the scan detector, the limits and the blocklists from @p config.
    void applyOptions(const ModuleConfig& config);

    /// Raises the alert of the scan @p finding.
    void raiseScan(const ScanFinding& finding);

    /// Raises the alert of the contact @p hit with a listed address.
    void raiseIoc(const Blocklists::Hit& hit);

    /// Does the periodic work and arms the timer again.
    void onTick();

    std::string ifc_spec_;                 ///< The interface to read.
    std::string helper_;                   ///< The script that sets up the profile.
    std::string blocklist_directory_;      ///< Where the blocklists are kept.
    HttpTransport* injected_transport_;    ///< The transport of a test, none in production.
    std::string stats_program_;            ///< The tool that asks ipfixprobe for its totals.
    Duration stats_deadline_;              ///< How long that tool may take.
    Context* context_ = nullptr;           ///< Set between start() and stop().
    std::string confdir_;                  ///< Where the helper and the firewall look.
    Subscription interface_changed_;       ///< The subscription to InterfaceChanged.
    Subscription device_removed_;          ///< The subscription to DeviceRemoved.
    std::unique_ptr<Timer> timer_;         ///< The periodic check, or a check right away.
    std::unique_ptr<ChildProcess> child_;  ///< The latest helper, running if running_.
    bool running_ = false;                 ///< The helper has not ended yet.
    /// The helper is told to reload ipfixprobe even if the profile matches, until a run succeeds.
    bool force_ = true;
    std::string helper_error_;                    ///< Why the last run failed, empty if it did not.
    std::unique_ptr<HelperProcess> stats_query_;  ///< The question to ipfixprobe, while it runs.
    /// The packets that the kernel dropped before ipfixprobe read them, since its capture started.
    std::optional<uint64_t> capture_drops_;
    bool offloading_ = false;                 ///< Hardware flow offloading is on.
    std::optional<TimePoint> last_data_;      ///< When the last flows were processed.
    std::unique_ptr<FlowReader> reader_;      ///< Reads on a thread, destroyed after pump_.
    std::unique_ptr<FlowPump> pump_;          ///< Passes the flows to the Inventory.
    FlowStats stats_;                         ///< The traffic of the devices.
    ScanDetector scans_;                      ///< Finds the devices that scan.
    std::string option_message_;              ///< The options that were ignored, for the status.
    std::string blocklist_warnings_;          ///< The blocklist sections that were skipped.
    std::string wan_interface_;               ///< The network whose coming up makes the lists due.
    std::unique_ptr<HelperHttpClient> http_;  ///< Sends the downloads unless a test brought one.
    std::unique_ptr<Blocklists> blocklists_;  ///< The lists, set between start() and stop().
    uint64_t scan_findings_ = 0;              ///< The scans that were reported.
};

}  // namespace marmot::flows
