#pragma once

#include <set>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/module.h"
#include "core/option_reader.h"

namespace marmot {

/// The rule `device_gone` of `inventory_rules`: an important device is offline.
///
/// The condition is reported on every tick while it holds. The rule has the enable flag
/// `device_gone_enabled` (default 1), and when disabled it resolves what it reported.
class DeviceGoneRule final {
  public:
    static constexpr AlertType kType = AlertType::kDeviceGone;  ///< The type the rule raises.

    /// Takes the devices with an open alert from the alerts. @p context and @p status must
    /// outlive the rule, which counts in @p status.
    DeviceGoneRule(Context& context, ModuleStatus& status);

    DeviceGoneRule(const DeviceGoneRule&) = delete;
    DeviceGoneRule& operator=(const DeviceGoneRule&) = delete;
    DeviceGoneRule(DeviceGoneRule&&) = delete;
    DeviceGoneRule& operator=(DeviceGoneRule&&) = delete;
    ~DeviceGoneRule() = default;

    /// Reads the option of the rule from @p options, and resolves what the rule reported if it is
    /// disabled. @p config is not used.
    void configure(OptionReader& options, const ModuleConfig& config);

    /// Keeps `device_gone` for the important devices that are offline, reporting them again, and
    /// resolves it for the ones that left, went online or are not important any more. Does
    /// nothing while the rule is disabled.
    void tick();

  private:
    Context& context_;      ///< Where the rule reads and reports.
    ModuleStatus& status_;  ///< The status of the module, where the rule counts.
    bool enabled_ = true;   ///< Option `device_gone_enabled`.
    /// The devices that `device_gone` is reported for, from the open alerts at the start, so that
    /// the ones that went online or left are resolved.
    std::set<MacAddr> gone_;
};

}  // namespace marmot
