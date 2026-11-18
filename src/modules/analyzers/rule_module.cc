#include "modules/analyzers/rule_module.h"

#include <algorithm>
#include <expected>
#include <iterator>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/rule.h"

namespace marmot {

RuleModule::RuleModule(std::span<const RuleEntry> rules) : table_(rules) {}

std::expected<void, std::string> RuleModule::start(Context& context) {
    status_ = ModuleStatus{};
    status_.state = ModuleState::kRunning;
    std::ranges::transform(table_, std::back_inserter(rules_),
                           [&](const RuleEntry& entry) { return entry.create(context, status_); });
    reload(context.config);
    timer_ = context.timers.create([this] { tick(); });
    timer_->start(kTickInterval);
    return {};
}

void RuleModule::reload(const ModuleConfig& config) {
    if (status_.state != ModuleState::kRunning) {
        return;
    }
    OptionReader options(config);
    for (const auto& rule : rules_) {
        rule->configure(options, config);
    }
    status_.message = options.message();
}

void RuleModule::stop() {
    timer_.reset();
    for (const auto& rule : rules_) {
        rule->stop();
    }
    rules_.clear();
    status_.state = ModuleState::kStopped;
}

ModuleStatus RuleModule::status() const { return status_; }

std::vector<AlertType> RuleModule::alertTypes() const {
    std::vector<AlertType> types;
    std::ranges::transform(table_, std::back_inserter(types), &RuleEntry::type);
    return types;
}

void RuleModule::tick() {
    timer_->start(kTickInterval);
    for (const auto& rule : rules_) {
        rule->tick();
    }
}

}  // namespace marmot
