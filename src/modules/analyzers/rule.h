#pragma once

#include <chrono>
#include <memory>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/module.h"
#include "core/option_reader.h"

namespace marmot {

/// How often a RuleModule calls Rule::tick().
constexpr Duration kTickInterval = std::chrono::minutes{1};

/// One detection rule of a RuleModule.
///
/// A rule is made when the module starts, gets its options in configure() at the start and at
/// every reload, and lives until the module stops. It keeps what is its own: its options, its
/// state, its subscriptions, its alerts and the moment it counts them with countAlert(). It gets
/// the Context and the status of its module when it is made, and keeps them for its life. The
/// module only calls the functions below, in the order of its table. A rule subscribes in its
/// constructor and the subscriptions capture its address, so it is never copied or moved.
class Rule {
  public:
    Rule(const Rule&) = delete;
    Rule& operator=(const Rule&) = delete;
    Rule(Rule&&) = delete;
    Rule& operator=(Rule&&) = delete;
    virtual ~Rule();

    /// Reads the options of the rule from @p options and what else it needs from @p config. It
    /// resolves what the rule reported if it is disabled.
    virtual void configure(OptionReader& options, const ModuleConfig& config) = 0;

    /// Runs the rule once a minute. The default does nothing.
    virtual void tick() {}

    /// Makes the final decisions before the rule is destroyed. The destructor decides nothing.
    virtual void stop() {}

  protected:
    /// Keeps @p context and @p status, which is the status of the module, both of which must
    /// outlive the rule.
    Rule(Context& context, ModuleStatus& status);

    /// Returns where the rule reads and reports.
    Context& context() const { return context_; }

    /// Returns the status of the module, where the rule counts.
    ModuleStatus& moduleStatus() const { return status_; }

    /// Counts one detection of the rule in the status of the module and sets `last_data` to
    /// @p now.
    ///
    /// A rule counts what it detected, including a detection that an ignore rule keeps from
    /// opening an alert.
    void countAlert(TimePoint now);

  private:
    Context& context_;      ///< Where the rule reads and reports.
    ModuleStatus& status_;  ///< The status of the module, where the rule counts.
};

/// How a RuleModule creates one of its rules, and the type it raises.
struct RuleEntry {
    AlertType type;  ///< The type the rule raises.
    /// Creates the rule, which subscribes and counts in @p status, which must outlive it.
    std::unique_ptr<Rule> (*create)(Context& context, ModuleStatus& status);
};

/// Returns the entry of the rule class @p T, with its `kType` and a factory of it, so that an
/// entry cannot name one type and create another rule.
template <typename T>
constexpr RuleEntry ruleEntry() {
    return {T::kType, [](Context& context, ModuleStatus& status) -> std::unique_ptr<Rule> {
                return std::make_unique<T>(context, status);
            }};
}

}  // namespace marmot
