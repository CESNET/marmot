#pragma once

#include <set>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/rule.h"

namespace marmot {

/// The rule `device_gone` of `inventory_rules`: a watched device is offline.
///
/// The condition is reported on every tick while it holds.
class DeviceGoneRule final : public Rule {
  public:
    static constexpr AlertType kType = AlertType::kDeviceGone;  ///< The type the rule raises.

    /// Takes the devices with an open alert from the alerts. @p context and @p status must
    /// outlive the rule, which counts in @p status.
    DeviceGoneRule(Context& context, ModuleStatus& status);

    /// Keeps `device_gone` for the watched devices that are offline, reporting them again, and
    /// resolves it for the ones that left, went online or are not watched any more.
    void tick() override;

  private:
    /// The devices that `device_gone` is reported for, from the open alerts at the start, so that
    /// the ones that went online or left are resolved.
    std::set<MacAddr> gone_;
};

}  // namespace marmot
