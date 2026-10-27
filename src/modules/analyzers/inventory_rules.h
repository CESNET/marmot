#pragma once

#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/event_bus.h"
#include "core/module.h"

namespace marmot {

/// The analyzer `inventory-rules`: alerts about what the Inventory learns.
///
/// For now one rule: a device that is seen for the first time raises a `new_device` alert, unless
/// the Core is still learning the network (see Core::learning()).
class InventoryRules final : public Module {
  public:
    std::string_view name() const override { return "inventory-rules"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override { return {AlertType::kNewDevice}; }

  private:
    /// Raises the alert for the new device @p mac.
    void onDeviceAdded(const MacAddr& mac);

    Context* context_ = nullptr;  ///< Set while running.
    Subscription device_added_;   ///< The subscription to DeviceAdded, empty while stopped.
    ModuleStatus status_;         ///< What status() returns, with the counter alerts.
};

}  // namespace marmot
