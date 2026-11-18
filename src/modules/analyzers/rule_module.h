#pragma once

#include <expected>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "core/alert_type.h"
#include "core/module.h"
#include "core/timer.h"
#include "modules/analyzers/rule.h"

namespace marmot {

/// A module that is a fixed list of rules with one tick a minute.
///
/// A subclass gives its table of RuleEntry and its name. The module creates the rules in the
/// order of the table when it starts (which is the order in which they subscribe), gives them the
/// options at the start and at every reload, calls their tick() once a minute in the order of the
/// table, and destroys them when it stops. A reload never recreates a rule. A rule decides what
/// it counts, what it subscribes to, what its options are and what it raises, the module looks at
/// none of it. A rule with a final decision, such as NewDeviceRule, puts it in Rule::stop(), which
/// stop() calls for every rule while all of them still exist.
///
/// The alert types come from the table, so they are known before the first start and while the
/// module is stopped.
///
/// The members are destroyed in reverse, so the timer goes first, then the rules with their
/// subscriptions, then the status that they counted in. Destroying a running module destroys its
/// rules without calling Rule::stop(), so stop() comes first when the final decisions matter.
class RuleModule : public Module {
  public:
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override;  ///< From the table, also while stopped.

  protected:
    /// Takes the table @p rules, which must outlive the module and holds the rules in tick order.
    explicit RuleModule(std::span<const RuleEntry> rules);

  private:
    /// Runs the rules once a minute, and arms the timer again.
    void tick();

    std::span<const RuleEntry> table_;          ///< Static.
    ModuleStatus status_;                       ///< What status() returns, outlives rules_.
    std::vector<std::unique_ptr<Rule>> rules_;  ///< Empty while stopped.
    std::unique_ptr<Timer> timer_;              ///< The tick, empty while stopped.
};

}  // namespace marmot
