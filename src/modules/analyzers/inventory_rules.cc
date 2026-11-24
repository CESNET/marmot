#include "modules/analyzers/inventory_rules.h"

#include <array>

#include "modules/analyzers/device_gone_rule.h"
#include "modules/analyzers/ip_without_lease_rule.h"
#include "modules/analyzers/new_device_rule.h"
#include "modules/analyzers/new_open_port_rule.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/rule_module.h"

namespace marmot {

namespace {

/// The rules of the module in tick order, which is the order in which they subscribe at the start.
constexpr std::array kRules = {ruleEntry<NewDeviceRule>(), ruleEntry<DeviceGoneRule>(),
                               ruleEntry<IpWithoutLeaseRule>(), ruleEntry<NewOpenPortRule>()};

}  // namespace

InventoryRules::InventoryRules() : RuleModule(kRules) {}

}  // namespace marmot
