#pragma once

#include <optional>
#include <string>

#include "core/alert_type.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "core/option_reader.h"

namespace marmot {

/// The rule `wan_down` of `link_rules`: the WAN is down.
///
/// The WAN interface is down or its device has no carrier. It is the network of the main option
/// `wan_interface` (default `wan`), and the alert is about that network. When the option changes,
/// the alert of the old interface is resolved. The tick reports the WAN again. The rule has the
/// enable flag `wan_down_enabled` (default 1), and when disabled it resolves what it reported.
class WanDownRule final {
  public:
    static constexpr AlertType kType = AlertType::kWanDown;  ///< The type the rule raises.

    /// Subscribes to the events of the rule. @p context and @p status must outlive the rule,
    /// which counts in @p status.
    WanDownRule(Context& context, ModuleStatus& status);

    // The subscriptions capture the address.
    WanDownRule(const WanDownRule&) = delete;
    WanDownRule& operator=(const WanDownRule&) = delete;
    WanDownRule(WanDownRule&&) = delete;
    WanDownRule& operator=(WanDownRule&&) = delete;
    ~WanDownRule() = default;

    /// Reads the option of the rule from @p options and the WAN interface from @p config. It
    /// resolves the alerts of any other interface, and what the rule reported if it is disabled.
    void configure(OptionReader& options, const ModuleConfig& config);

    /// Reports the state of the WAN again, if it is known.
    void tick();

  private:
    /// Handles the change of the link of a port.
    void onLinkChanged(const LinkChanged& change);
    /// Handles the change of an interface.
    void onInterfaceChanged(const InterfaceChanged& change);
    /// Reports the state of the WAN, if it is known.
    void checkWan();

    Context& context_;                ///< Where the rule reads and reports.
    ModuleStatus& status_;            ///< The status of the module, where the rule counts.
    bool enabled_ = true;             ///< Option `wan_down_enabled`.
    std::string wan_;                 ///< The WAN interface, from the ModuleConfig.
    std::optional<bool> wan_down_;    ///< What was last reported for the WAN, to count the changes.
    Subscription link_changed_;       ///< The subscription to LinkChanged.
    Subscription interface_changed_;  ///< The subscription to InterfaceChanged.
};

}  // namespace marmot
