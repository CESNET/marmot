#pragma once

#include <string_view>

#include "modules/analyzers/rule_module.h"

namespace marmot {

/// The analyzer `inventory_rules`: alerts about what the Inventory learns.
///
/// It is made of the rules NewDeviceRule (`new_device`), DeviceGoneRule (`device_gone`),
/// IpWithoutLeaseRule (`ip_without_lease`) and NewOpenPortRule (`new_open_port`), each described
/// in its own header. They live while the module runs and the rule is enabled (see RuleModule), and
/// all share one tick once a minute (see RuleModule).
///
/// The conditions (`device_gone`, `ip_without_lease`) are reported on every tick while they hold.
/// A new device that still waits when the analyzer stops (a restart or a reload that disables it)
/// is decided then, with the name and address it has by then.
///
/// Each rule has an enable flag in the module options (`new_device_enabled`,
/// `device_gone_enabled`, `ip_without_lease_enabled`, `new_open_port_enabled`, default 1 except
/// for `new_device_enabled`, which is 0, see RuleModule). A reload gives the options to the running
/// rules, which keep their state.
class InventoryRules final : public RuleModule {
  public:
    /// Creates the module, which makes its rules when it starts.
    InventoryRules();

    std::string_view name() const override { return "inventory_rules"; }
};

}  // namespace marmot
