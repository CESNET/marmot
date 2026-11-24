#pragma once

#include <string_view>

#include "modules/analyzers/rule_module.h"

namespace marmot {

/// The analyzer `resource_rules`: alerts about how loaded the router is.
///
/// Each rule reads the SystemSample of the source `system` and alerts when its level stays
/// crossed for the hold time, and reports the settled level on every sample. The summary of an
/// alert names the threshold, the hold time and the lowest and highest value of the run that
/// settled it, rounded down to whole units (the free flash to the nearest tenth). The alerts are
/// about the router itself. The four rules are rows of one table in `resource_rules.cc`, each a
/// ResourceRule that its row describes. They work from events, so the tick once a minute (see
/// RuleModule) has nothing to do for them.
/// - `cpu_high`: the CPU load is at `cpu_percent` (default 95, from 1 to 100) or more.
/// - `ram_high`: the memory in use is at `ram_percent` (default 90, from 1 to 100) or more.
/// - `temperature_high`: the highest temperature is at `temperature_c` (default 95, from 1 to
///   150) degrees Celsius or more. A router without sensors gives no temperature.
/// - `storage_low`: the free space of the flash is under `flash_free_percent` (default 5, from 1
///   to 99) of its size.
///
/// Each rule has an enable flag in the module options (`cpu_high_enabled`, `ram_high_enabled`,
/// `temperature_high_enabled`, `storage_low_enabled`, default 1) and a hold time in minutes
/// (`cpu_high_hold_min`, `ram_high_hold_min`, `temperature_high_hold_min`,
/// `storage_low_hold_min`, default: the hold time of the configuration). A disabled rule resolves
/// what it reported. A new threshold starts the hold again.
class ResourceRules final : public RuleModule {
  public:
    /// Creates the module, which makes its rules when it starts.
    ResourceRules();

    std::string_view name() const override { return "resource_rules"; }
};

}  // namespace marmot
