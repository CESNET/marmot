#pragma once

#include <set>
#include <string>

#include "core/alert_type.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/subject.h"

namespace marmot {

/// The rule `port_down` of `link_rules`: a port lost its carrier.
///
/// A port that was never connected does not alert, and the device of the WAN interface is left to
/// `wan_down`. The tick reports the ports that are down again. The user can disregard an open
/// `port_down` alert (the event AlertDisregarded), which then stays closed until the link has come
/// back and goes down again. The rule has the enable flag `port_down_enabled` (default 1), and
/// when disabled it resolves what it reported.
class PortDownRule final {
  public:
    static constexpr AlertType kType = AlertType::kPortDown;  ///< The type the rule raises.

    /// Takes the ports with an open alert from the alerts and subscribes to the events of the
    /// rule. @p context and @p status must outlive the rule, which counts in @p status.
    PortDownRule(Context& context, ModuleStatus& status);

    // The subscriptions capture the address.
    PortDownRule(const PortDownRule&) = delete;
    PortDownRule& operator=(const PortDownRule&) = delete;
    PortDownRule(PortDownRule&&) = delete;
    PortDownRule& operator=(PortDownRule&&) = delete;
    ~PortDownRule() = default;

    /// Reads the option of the rule from @p options and the WAN interface from @p config, and
    /// resolves what the rule reported if it is disabled.
    void configure(OptionReader& options, const ModuleConfig& config);

    /// Reports the ports that are down again, and forgets the ones that left the Inventory.
    void tick();

  private:
    /// Handles the change of the link of a port.
    void onLinkChanged(const LinkChanged& change);
    /// Handles the disregard of an alert.
    void onAlertDisregarded(const AlertDisregarded& change);
    /// Reports that the port @p port is down.
    void reportPortDown(const PortRef& port);

    Context& context_;      ///< Where the rule reads and reports.
    ModuleStatus& status_;  ///< The status of the module, where the rule counts.
    bool enabled_ = true;   ///< Option `port_down_enabled`.
    std::string wan_;       ///< The WAN interface, from the ModuleConfig.
    /// The ports that lost their link and have not got it back, pruned by the tick.
    std::set<PortRef> down_;
    Subscription link_changed_;       ///< The subscription to LinkChanged.
    Subscription alert_disregarded_;  ///< The subscription to AlertDisregarded.
};

}  // namespace marmot
