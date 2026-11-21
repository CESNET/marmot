#pragma once

#include <cstdint>
#include <map>

#include "core/alert_type.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/subject.h"
#include "modules/analyzers/rule.h"

namespace marmot {

/// The rule `speed_changed` of `link_rules`: a link runs at another speed than the baseline of its
/// port.
///
/// The baseline is the first valid report (carrier and a speed above 0) of the port, and after a
/// restart the `was` of an open alert, else the newest valid speed in the saved link log. Reports
/// without a valid link are not judged. The alert follows the speed: it resolves when the baseline
/// speed returns. The tick reports the ports whose link differs from the baseline again.
///
/// The user can disregard an open `speed_changed` alert (the event AlertDisregarded). That makes
/// the current speed of the port its baseline, or, while the link is down, the next valid report
/// does. The change is saved with the next important snapshot. The rule has the enable flag
/// `speed_changed_enabled` (default 1), and when disabled it resolves what it reported. It drops
/// the baselines of the ports whose input was released (InputReleased), so that the first fresh
/// report is the baseline.
class SpeedChangedRule final : public Rule {
  public:
    static constexpr AlertType kType = AlertType::kSpeedChanged;  ///< The type the rule raises.

    /// Takes the baselines from the saved link log and the open alerts, and subscribes to the
    /// events of the rule. @p context and @p status must outlive the rule, which counts in
    /// @p status.
    SpeedChangedRule(Context& context, ModuleStatus& status);

    /// Reads the option of the rule from @p options, and resolves what the rule reported if it is
    /// disabled. @p config is not used.
    void configure(OptionReader& options, const ModuleConfig& config) override;

    /// Reports the ports whose link differs from the baseline again, and forgets the ports that
    /// left the Inventory.
    void tick() override;

  private:
    /// Handles the change of the link of a port.
    void onLinkChanged(const LinkChanged& change);
    /// Handles the disregard of an alert.
    void onAlertDisregarded(const AlertDisregarded& change);
    /// Forgets the baselines of the ports of the input that was released, so that the first
    /// fresh report becomes the baseline.
    void onInputReleased(const InputReleased& released);
    /// Sets the baseline of @p port to @p speed, unless that adds a port beyond the bound.
    void setBaseline(const PortRef& port, uint32_t speed);
    /// Reports that the link of @p port runs at @p speed, which differs from its baseline @p was.
    void reportSpeed(const PortRef& port, uint32_t speed, uint32_t was);

    bool enabled_ = true;  ///< Option `speed_changed_enabled`.
    /// The expected speed of each port, at most Inventory::kMaxPorts, pruned by the tick.
    std::map<PortRef, uint32_t> baselines_;
    Subscription link_changed_;       ///< The subscription to LinkChanged.
    Subscription alert_disregarded_;  ///< The subscription to AlertDisregarded.
    Subscription input_released_;     ///< The subscription to InputReleased.
};

}  // namespace marmot
