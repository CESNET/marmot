#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/subject.h"
#include "core/timer.h"
#include "modules/analyzers/sustained.h"

namespace marmot {

/// The analyzer `link_rules`: alerts about ports, the WAN and where devices are.
///
/// - `port_down`: a port lost its carrier (a port that was never connected does not alert, and
///   the device of the WAN interface is left to `wan_down`).
/// - `speed_changed`: a link runs at another speed than the baseline of its port. The baseline is
///   the first valid report (carrier and a speed above 0) of the port, and after a restart the
///   `was` of an open alert, else the newest valid speed in the saved link log. Reports without a
///   valid link are not judged. The alert follows the speed: it resolves when the baseline speed
///   returns.
/// - `error_rate`: a port counts errors on `error_percent` (default 1, from 1 to 100) of its
///   packets and at least 10 errors per minute, held for `error_hold_min` (default: the hold time
///   of the configuration).
///   Only counters that were refreshed since the previous tick count. While the source is silent
///   the alert stays as it is, and after a gap of more than three minutes the counters only set
///   a new baseline.
/// - `wan_down`: the WAN interface is down or its device has no carrier. It is the network of the
///   main option `wan_interface` (default `wan`), and the alert is about that network. When the
///   option changes, the alert of the old interface is resolved.
/// - `device_moved`: a device appeared on another wired port.
///
/// The conditions (`port_down`, `speed_changed`, `error_rate`, `wan_down`) are reported on every
/// evaluation, the level that holds as active and the one that does not as cleared, and nothing
/// while the level is unknown. The tick reports the ports that are down, the ports whose link
/// differs from the baseline and the WAN again every minute.
///
/// The user can disregard an open `port_down` or `speed_changed` alert (the event
/// AlertDisregarded). A disregarded `port_down` stays closed until the link has come back and
/// goes down again. A disregarded `speed_changed` makes the current speed of the port its
/// baseline, or, while the link is down, the next valid report does. The change is saved with the
/// next important snapshot.
///
/// Each rule has an enable flag in the module options (`port_down_enabled`,
/// `speed_changed_enabled`, `error_rate_enabled`, `wan_down_enabled`, `device_moved_enabled`,
/// default 1). A disabled rule resolves what it reported.
class LinkRules final : public Module {
  public:
    std::string_view name() const override { return "link_rules"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override {
        return {AlertType::kPortDown, AlertType::kSpeedChanged, AlertType::kErrorRate,
                AlertType::kWanDown, AlertType::kDeviceMoved};
    }

  private:
    /// What the tick knows about the counters of a port.
    struct ErrorState {
        /// Creates the state of a port whose rate holds for @p hold, with ticks that are at most
        /// @p max_gap apart.
        explicit ErrorState(Duration hold, Duration max_gap) : sustained(hold, max_gap) {}

        std::optional<Counters64> last;  ///< Counters at the previous observation.
        std::optional<TimePoint> seen;   ///< When the port was last seen at that observation.
        Sustained sustained;             ///< Holds the raw level of the rate.
    };

    /// Reads the options and resolves what the disabled rules reported.
    void applyConfig(const ModuleConfig& config);
    /// Handles the change of the link of a port.
    void onLinkChanged(const LinkChanged& change);
    /// Handles the disregard of an alert.
    void onAlertDisregarded(const AlertDisregarded& change);
    /// Handles the change of an interface.
    void onInterfaceChanged(const InterfaceChanged& change);
    /// Handles the change of the port of a device.
    void onAttachmentChanged(const AttachmentChanged& change);
    /// Reports the state of the WAN, if it is known.
    void checkWan();
    /// Sets the baseline of @p port to @p speed, unless that adds a port beyond the bound.
    void setBaseline(const PortRef& port, uint32_t speed);
    /// Reports that the link of @p port runs at @p speed, which differs from its baseline @p was.
    void reportSpeed(const PortRef& port, uint32_t speed, uint32_t was);
    /// Reports that the port @p port is down.
    void reportPortDown(const PortRef& port);
    /// Looks at the error counters once a minute, reports again what is down, and arms the timer
    /// again.
    void tick();
    /// Counts an alert in the status.
    void countAlert();

    Context* context_ = nullptr;         ///< Set while running.
    Subscription link_changed_;          ///< The subscription to LinkChanged, empty while stopped.
    Subscription alert_disregarded_;     ///< The subscription to AlertDisregarded.
    Subscription interface_changed_;     ///< The subscription to InterfaceChanged.
    Subscription attachment_changed_;    ///< The subscription to AttachmentChanged.
    std::unique_ptr<Timer> timer_;       ///< The tick, empty while stopped.
    bool port_down_enabled_ = true;      ///< Option `port_down_enabled`.
    bool speed_changed_enabled_ = true;  ///< Option `speed_changed_enabled`.
    bool error_rate_enabled_ = true;     ///< Option `error_rate_enabled`.
    bool wan_down_enabled_ = true;       ///< Option `wan_down_enabled`.
    bool device_moved_enabled_ = true;   ///< Option `device_moved_enabled`.
    uint64_t error_percent_ = 1;         ///< Option `error_percent`.
    Duration error_hold_ = std::chrono::minutes{15};  ///< Option `error_hold_min`.
    /// The expected speed of each port, at most Inventory::kMaxPorts, pruned by the tick.
    std::map<PortRef, uint32_t> baselines_;
    /// The counters and the raw level of each port, pruned by the tick.
    std::map<PortRef, ErrorState> errors_;
    /// The ports that lost their link and have not got it back, pruned by the tick.
    std::set<PortRef> down_;
    std::string wan_;               ///< The WAN interface, from the ModuleConfig.
    std::optional<bool> wan_down_;  ///< What was last reported for the WAN, to count the changes.
    ModuleStatus status_;           ///< What status() returns, with the counter alerts.
};

}  // namespace marmot
