#pragma once

#include <chrono>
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
#include "flows/flow_pump.h"
#include "flows/flow_reader.h"
#include "flows/flow_stats.h"
#include "openwrt/blob.h"
#include "openwrt/child_process.h"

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
/// flow offloading is on, because offloaded packets do not reach the flow capture.
///
/// It keeps statistics of the traffic of the devices (see FlowStats) and adds them to the reply
/// of the `device` call, in the table `modules.flows`, as the member `stats` when there are any
/// for the device:
/// `{"since", "inside": {"records", "sent", "received"}, "outside": {...}, "peers": [{"ip",
/// "names", "estimate", "error", "sent", "received", "records"}], "services": [{"protocol",
/// "port", "estimate", "error", "sent", "received", "records"}]}`. The times are epoch seconds,
/// and `since` is the start of an hour counted from the boot of the router, so it is not a round
/// hour of the clock. The bytes are those of the device (`sent` by it), `inside` and `outside`
/// tell where the peers are, the lists hold the 10 heaviest by `estimate`, and the figures are
/// approximate (see FlowStats::Summary).
class FlowsModule final : public Module {
  public:
    /// The interface that ipfixprobe writes to, see the profile that the module sets up.
    static constexpr std::string_view kDefaultInterface = "u:marmot-flows";

    /// The script that sets up the ipfixprobe profile.
    static constexpr std::string_view kDefaultHelper = "/usr/libexec/marmot-flows-profile";

    /// How often the profile and the offloading are checked.
    static constexpr std::chrono::seconds kSyncInterval{60};

    /// Reads from @p ifc_spec, a libtrap interface, and runs the script @p helper. Tests pass a
    /// file or a socket and a script of their own.
    explicit FlowsModule(std::string ifc_spec = std::string(kDefaultInterface),
                         std::string helper = std::string(kDefaultHelper))
        : ifc_spec_(std::move(ifc_spec)), helper_(std::move(helper)) {}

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

    /// Returns no alert types, the module raises no alerts.
    std::vector<AlertType> alertTypes() const override { return {}; }

    /// Adds the flow statistics of @p mac to @p reply, if there are any.
    void deviceDetail(const MacAddr& mac, BlobBuilder& reply) const override;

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

    /// Looks at the firewall configuration for flow offloading.
    void checkOffloading();

    /// Does the periodic work and arms the timer again.
    void onTick();

    std::string ifc_spec_;                 ///< The interface to read.
    std::string helper_;                   ///< The script that sets up the profile.
    Context* context_ = nullptr;           ///< Set between start() and stop().
    std::string confdir_;                  ///< Where the helper and the firewall look.
    Subscription interface_changed_;       ///< The subscription to InterfaceChanged.
    std::unique_ptr<Timer> timer_;         ///< The periodic check, or a check right away.
    std::unique_ptr<ChildProcess> child_;  ///< The latest helper, running if running_.
    bool running_ = false;                 ///< The helper has not ended yet.
    /// The helper is told to reload ipfixprobe even if the profile matches, until a run succeeds.
    bool force_ = true;
    std::string helper_error_;                   ///< Why the last run failed, empty if it did not.
    bool offloading_ = false;                    ///< The firewall has flow offloading on.
    ModuleState state_ = ModuleState::kStopped;  ///< Between start() and stop().
    std::string start_error_;                    ///< Why start() failed, empty if it did not.
    std::optional<TimePoint> last_data_;         ///< When the last flows were processed.
    std::unique_ptr<FlowReader> reader_;         ///< Reads on a thread, destroyed after pump_.
    std::unique_ptr<FlowPump> pump_;             ///< Passes the flows to the Inventory.
    FlowStats stats_;                            ///< The traffic of the devices.
};

}  // namespace marmot::flows
