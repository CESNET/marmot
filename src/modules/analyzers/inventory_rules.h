#pragma once

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/module.h"
#include "core/timer.h"
#include "modules/analyzers/device_gone_rule.h"
#include "modules/analyzers/ip_without_lease_rule.h"
#include "modules/analyzers/new_device_rule.h"
#include "modules/analyzers/new_open_port_rule.h"

namespace marmot {

/// The analyzer `inventory_rules`: alerts about what the Inventory learns.
///
/// It is made of the rules NewDeviceRule (`new_device`), DeviceGoneRule (`device_gone`),
/// IpWithoutLeaseRule (`ip_without_lease`) and NewOpenPortRule (`new_open_port`), each described
/// in its own header. They live while the module runs, and all share one tick once a minute.
///
/// The conditions (`device_gone`, `ip_without_lease`) are reported on every tick while they hold.
/// A new device that still waits when the analyzer stops (a restart or a reload that disables it)
/// is decided then, with the name and address it has by then.
///
/// Each rule has an enable flag in the module options (`new_device_enabled`,
/// `device_gone_enabled`, `ip_without_lease_enabled`, `new_open_port_enabled`, default 1). A
/// disabled rule resolves what it reported. A reload gives the options to the running rules,
/// which keep their state.
class InventoryRules final : public Module {
  public:
    std::string_view name() const override { return "inventory_rules"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override {
        return {AlertType::kNewDevice, AlertType::kDeviceGone, AlertType::kIpWithoutLease,
                AlertType::kNewOpenPort};
    }

  private:
    /// The rules of the module, which live while it runs.
    ///
    /// They are constructed in the order of the members, which is the order in which they
    /// subscribe.
    struct Rules {
        /// Creates the rules, which count in @p status.
        Rules(Context& context, ModuleStatus& status);

        NewDeviceRule new_device;             ///< The rule `new_device`.
        DeviceGoneRule device_gone;           ///< The rule `device_gone`.
        IpWithoutLeaseRule ip_without_lease;  ///< The rule `ip_without_lease`.
        NewOpenPortRule new_open_port;        ///< The rule `new_open_port`.
    };

    /// Runs the rules that look at the state once a minute, and arms the timer again.
    void tick();

    /// What status() returns. Declared before rules_, which count in it.
    ModuleStatus status_;
    std::optional<Rules> rules_;    ///< Set while running.
    std::unique_ptr<Timer> timer_;  ///< The tick, empty while stopped.
};

}  // namespace marmot
