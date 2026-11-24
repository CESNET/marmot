#include "modules/analyzers/link_rules.h"

#include <array>

#include "modules/analyzers/device_moved_rule.h"
#include "modules/analyzers/error_rate_rule.h"
#include "modules/analyzers/port_down_rule.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/rule_module.h"
#include "modules/analyzers/speed_changed_rule.h"
#include "modules/analyzers/wan_down_rule.h"

namespace marmot {

namespace {

/// The rules of the module in tick order, which is the order in which they subscribe at the start.
constexpr std::array kRules = {ruleEntry<PortDownRule>(), ruleEntry<SpeedChangedRule>(),
                               ruleEntry<WanDownRule>(), ruleEntry<ErrorRateRule>(),
                               ruleEntry<DeviceMovedRule>()};

}  // namespace

LinkRules::LinkRules() : RuleModule(kRules) {}

}  // namespace marmot
