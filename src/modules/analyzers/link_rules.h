#pragma once

#include <string_view>

#include "modules/analyzers/rule_module.h"

namespace marmot {

/// The analyzer `link_rules`: alerts about ports, the WAN and where devices are.
///
/// It is made of the rules PortDownRule (`port_down`), SpeedChangedRule (`speed_changed`),
/// WanDownRule (`wan_down`), ErrorRateRule (`error_rate`) and DeviceMovedRule (`device_moved`),
/// each described in its own header. They live while the module runs and the rule is enabled (see
/// RuleModule), and all share one tick once a minute (see RuleModule).
///
/// The conditions (`port_down`, `speed_changed`, `error_rate`, `wan_down`) are reported on every
/// evaluation, the level that holds as active and the one that does not as cleared, and nothing
/// while the level is unknown. The tick reports the ports that are down, the ports whose link
/// differs from the baseline and the WAN again every minute.
///
/// Each rule has an enable flag in the module options (`port_down_enabled`,
/// `speed_changed_enabled`, `error_rate_enabled`, `wan_down_enabled`, `device_moved_enabled`,
/// default 1, see RuleModule). A reload gives the options to the running rules, which keep their
/// state.
class LinkRules final : public RuleModule {
  public:
    /// Creates the module, which makes its rules when it starts.
    LinkRules();

    std::string_view name() const override { return "link_rules"; }
};

}  // namespace marmot
