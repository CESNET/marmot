#pragma once

#include <string_view>

#include "modules/analyzers/rule_module.h"

namespace marmot {

/// The analyzer `load_rules`: alerts about how busy the WAN and the Wi-Fi channels are.
///
/// It is made of the rules WanSaturatedRule (`wan_saturated`), DeviceTrafficRule
/// (`device_traffic`) and WifiChannelOverloadedRule (`wifi_channel_overloaded`), each described
/// in its own header. They live while the module runs and the rule is enabled (see RuleModule).
/// They work from events, so the tick once a minute (see RuleModule) has nothing to do for them.
///
/// The WAN is the interface that the main option `wan_interface` names (default `wan`). Each
/// rule reports its settled level on every sample, and nothing while it is unknown.
///
/// `wan_saturated` and `wifi_channel_overloaded` have an enable flag in the module options
/// (`wan_saturated_enabled`, `wifi_channel_overloaded_enabled`, default 1, see RuleModule) and a
/// hold time in minutes (`wan_saturated_hold_min`, `wifi_channel_overloaded_hold_min`, default: the
/// hold time of the configuration). `device_traffic` has no flag and does nothing without a
/// threshold. A reload gives the options to the running rules, which keep their state.
class LoadRules final : public RuleModule {
  public:
    /// Creates the module, which makes its rules when it starts.
    LoadRules();

    std::string_view name() const override { return "load_rules"; }
};

}  // namespace marmot
