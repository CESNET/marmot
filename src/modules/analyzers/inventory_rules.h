#pragma once

#include <expected>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/event_bus.h"
#include "core/module.h"
#include "core/timer.h"

namespace marmot {

/// The analyzer `inventory_rules`: alerts about what the Inventory learns.
///
/// A device that is seen for the first time raises a `new_device` alert, and an important device
/// that is offline keeps a `device_gone` condition. Each rule has an enable flag in the module
/// options (`new_device_enabled`, `device_gone_enabled`, default 1). A disabled rule resolves
/// what it reported.
class InventoryRules final : public Module {
  public:
    std::string_view name() const override { return "inventory_rules"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override {
        return {AlertType::kNewDevice, AlertType::kDeviceGone};
    }

  private:
    /// Reads the options and resolves what the disabled rules reported.
    void applyConfig(const ModuleConfig& config);
    /// Raises the alert for the new device @p mac.
    void onDeviceAdded(const MacAddr& mac);
    /// Runs the rules that look at the state once a minute, and arms the timer again.
    void tick();
    /// Keeps `device_gone` for the important devices that are offline, reporting changes only.
    void checkDevicesGone();
    /// Resolves the open alerts of @p type.
    void resolveAll(AlertType type);

    Context* context_ = nullptr;       ///< Set while running.
    Subscription device_added_;        ///< The subscription to DeviceAdded, empty while stopped.
    std::unique_ptr<Timer> timer_;     ///< The tick, empty while stopped.
    bool new_device_enabled_ = true;   ///< Option `new_device_enabled`.
    bool device_gone_enabled_ = true;  ///< Option `device_gone_enabled`.
    /// The devices that `device_gone` was reported active for, from the open alerts at the start.
    std::set<MacAddr> gone_;
    ModuleStatus status_;  ///< What status() returns, with the counter alerts.
};

}  // namespace marmot
