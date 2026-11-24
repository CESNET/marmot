#pragma once

#include "core/alert_type.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/rule.h"

namespace marmot {

/// The rule `device_moved` of `link_rules`: a device appeared on another wired port.
///
/// Only wired ports count, the access points of Wi-Fi are no ports of the Inventory.
class DeviceMovedRule final : public Rule {
  public:
    static constexpr AlertType kType = AlertType::kDeviceMoved;  ///< The type the rule raises.

    /// Subscribes to the events of the rule. @p context and @p status must outlive the rule,
    /// which counts in @p status.
    DeviceMovedRule(Context& context, ModuleStatus& status);

  private:
    /// Handles the change of the port of a device.
    void onAttachmentChanged(const AttachmentChanged& change);

    Subscription attachment_changed_;  ///< The subscription to AttachmentChanged.
};

}  // namespace marmot
