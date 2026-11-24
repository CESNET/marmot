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
/// A subclass gives its table of RuleEntry and its name. The module owns the enable flags of the
/// rules. The flag of an entry is named after its alert type with `_enabled` (`port_down_enabled`)
/// and its default comes from the entry (RuleFlag), an entry without a flag always runs and reads
/// no option. When the module starts and at every reload it reads the flag of each entry in the
/// order of the table. An enabled rule that does not exist is created (which is the order in
/// which new rules subscribe) and then gets the options in configure(), one that exists only gets
/// them. A disabled rule is destroyed without Rule::stop(), so what it still has to decide is
/// dropped, and the open alerts of its type are closed as untracked, also when the rule was not
/// there, such as the alerts that were loaded for a rule that starts disabled. The options of a
/// disabled rule are not read, so their invalid values are not named. A rule that is enabled
/// again starts as it does after a start. The module calls the tick() of the rules once a
/// minute in the order of the table and destroys them when it stops. A rule decides what it
/// counts, what it subscribes to, what its other options are and what it raises, the module looks
/// at none of it. A rule that is created by a reload subscribes after the ones that exist, which
/// is safe because no rule depends on the order in which another rule gets an event. A rule with
/// a final decision, such as NewDeviceRule, puts it in Rule::stop(), which stop() calls for every
/// rule that exists while all of them still exist.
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

    std::span<const RuleEntry> table_;  ///< Static.
    ModuleStatus status_;               ///< What status() returns, outlives rules_.
    Context* context_ = nullptr;        ///< Where the rules read and report, null while stopped.
    /// One slot per entry of the table, empty while its rule is disabled, no slots while stopped.
    std::vector<std::unique_ptr<Rule>> rules_;
    std::unique_ptr<Timer> timer_;  ///< The tick, empty while stopped.
};

}  // namespace marmot
