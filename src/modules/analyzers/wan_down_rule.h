#pragma once

#include <chrono>
#include <optional>
#include <string>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/rule.h"

namespace marmot {

/// The rule `wan_down` of `link_rules`: the WAN is down.
///
/// The WAN interface is down or its device has no carrier. It is the network of the main option
/// `wan_interface` (default `wan`), and the alert is about that network. When the option changes,
/// the alert of the old interface is resolved. The tick reports the WAN again. The rule has the
/// enable flag `wan_down_enabled` (default 1), and when disabled it resolves what it reported.
///
/// After the boot of the router the WAN is down until it gets its address. So in the first
/// kBootGrace of uptime the rule reports a down WAN only after it reported the WAN up, and the
/// tick reports a WAN that is still down when the grace is over. A reload or a restart of the
/// daemon does not start the grace again.
class WanDownRule final : public Rule {
  public:
    static constexpr AlertType kType = AlertType::kWanDown;  ///< The type the rule raises.

    /// Subscribes to the events of the rule. @p context and @p status must outlive the rule,
    /// which counts in @p status.
    WanDownRule(Context& context, ModuleStatus& status);

    /// Reads the option of the rule from @p options and the WAN interface from @p config. It
    /// resolves the alerts of any other interface, and what the rule reported if it is disabled.
    void configure(OptionReader& options, const ModuleConfig& config) override;

    /// Reports the state of the WAN again, if it is known.
    void tick() override;

  private:
    /// How long after the boot a WAN may be down without an alert while it comes up.
    static constexpr Duration kBootGrace = std::chrono::minutes{3};

    /// Handles the change of the link of a port.
    void onLinkChanged(const LinkChanged& change);
    /// Handles the change of an interface.
    void onInterfaceChanged(const InterfaceChanged& change);
    /// Forgets what was reported if the router links were released.
    void onInputReleased(const InputReleased& released);
    /// Reports the state of the WAN, if it is known.
    void checkWan();

    bool enabled_ = true;             ///< Option `wan_down_enabled`.
    std::string wan_;                 ///< The WAN interface, from the ModuleConfig.
    std::optional<bool> wan_down_;    ///< What was last reported for the WAN, to count the changes.
    Subscription link_changed_;       ///< The subscription to LinkChanged.
    Subscription interface_changed_;  ///< The subscription to InterfaceChanged.
    Subscription input_released_;     ///< The subscription to InputReleased.
};

}  // namespace marmot
