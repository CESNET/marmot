#include "modules/analyzers/load_rules.h"

#include <array>

#include "modules/analyzers/device_traffic_rule.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/rule_module.h"
#include "modules/analyzers/wan_saturated_rule.h"
#include "modules/analyzers/wifi_channel_overloaded_rule.h"

namespace marmot {

namespace {

/// The rules of the module, in the order of alertTypes().
constexpr std::array kRules = {ruleEntry<WanSaturatedRule>(), ruleEntry<DeviceTrafficRule>(),
                               ruleEntry<WifiChannelOverloadedRule>()};

}  // namespace

LoadRules::LoadRules() : RuleModule(kRules) {}

}  // namespace marmot
