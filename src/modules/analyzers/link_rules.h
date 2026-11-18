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
#include "modules/analyzers/device_moved_rule.h"
#include "modules/analyzers/error_rate_rule.h"
#include "modules/analyzers/port_down_rule.h"
#include "modules/analyzers/speed_changed_rule.h"
#include "modules/analyzers/wan_down_rule.h"

namespace marmot {

/// The analyzer `link_rules`: alerts about ports, the WAN and where devices are.
///
/// It is made of the rules PortDownRule (`port_down`), SpeedChangedRule (`speed_changed`),
/// WanDownRule (`wan_down`), ErrorRateRule (`error_rate`) and DeviceMovedRule (`device_moved`),
/// each described in its own header. They live while the module runs, and all share one tick
/// once a minute.
///
/// The conditions (`port_down`, `speed_changed`, `error_rate`, `wan_down`) are reported on every
/// evaluation, the level that holds as active and the one that does not as cleared, and nothing
/// while the level is unknown. The tick reports the ports that are down, the ports whose link
/// differs from the baseline and the WAN again every minute.
///
/// Each rule has an enable flag in the module options (`port_down_enabled`,
/// `speed_changed_enabled`, `error_rate_enabled`, `wan_down_enabled`, `device_moved_enabled`,
/// default 1). A disabled rule resolves what it reported. A reload gives the options to the
/// running rules, which keep their state.
class LinkRules final : public Module {
  public:
    std::string_view name() const override { return "link_rules"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override {
        return {AlertType::kPortDown, AlertType::kSpeedChanged, AlertType::kErrorRate,
                AlertType::kWanDown, AlertType::kDeviceMoved};
    }

  private:
    /// The rules of the module, which live while it runs.
    ///
    /// They are constructed in the order of the members, which is the order in which they
    /// subscribe, so on LinkChanged `port_down` comes first, then `speed_changed` and `wan_down`.
    struct Rules {
        /// Creates the rules, which count in @p status.
        Rules(Context& context, ModuleStatus& status);

        PortDownRule port_down;          ///< The rule `port_down`.
        SpeedChangedRule speed_changed;  ///< The rule `speed_changed`.
        WanDownRule wan_down;            ///< The rule `wan_down`.
        ErrorRateRule error_rate;        ///< The rule `error_rate`.
        DeviceMovedRule device_moved;    ///< The rule `device_moved`.
    };

    /// Runs the rules that look at the state once a minute, and arms the timer again.
    void tick();

    /// What status() returns. Declared before rules_, which count in it.
    ModuleStatus status_;
    std::optional<Rules> rules_;    ///< Set while running.
    std::unique_ptr<Timer> timer_;  ///< The tick, empty while stopped.
};

}  // namespace marmot
