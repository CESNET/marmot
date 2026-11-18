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
/// Only wired ports count, the access points of Wi-Fi are no ports of the Inventory. The rule
/// has the enable flag `device_moved_enabled` (default 1), and when disabled it raises nothing.
class DeviceMovedRule final : public Rule {
  public:
    static constexpr AlertType kType = AlertType::kDeviceMoved;  ///< The type the rule raises.

    /// Subscribes to the events of the rule. @p context and @p status must outlive the rule,
    /// which counts in @p status.
    DeviceMovedRule(Context& context, ModuleStatus& status);

    /// Reads the option of the rule from @p options. @p config is not used.
    void configure(OptionReader& options, const ModuleConfig& config) override;

  private:
    /// Handles the change of the port of a device.
    void onAttachmentChanged(const AttachmentChanged& change);

    Context& context_;                 ///< Where the rule reads and reports.
    ModuleStatus& status_;             ///< The status of the module, where the rule counts.
    bool enabled_ = true;              ///< Option `device_moved_enabled`.
    Subscription attachment_changed_;  ///< The subscription to AttachmentChanged.
};

}  // namespace marmot
