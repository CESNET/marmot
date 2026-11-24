#include "modules/analyzers/rule_module.h"

#include <algorithm>
#include <cstddef>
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
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/rule.h"

namespace marmot {

namespace {

/// Returns the name of the enable flag of @p entry, the name of its alert type with `_enabled`.
std::string flagName(const RuleEntry& entry) {
    return std::string(alertTypeInfo(entry.type).name) + "_enabled";
}

}  // namespace

RuleModule::RuleModule(std::span<const RuleEntry> rules) : table_(rules) {}

std::expected<void, std::string> RuleModule::start(Context& context) {
    status_ = ModuleStatus{};
    status_.state = ModuleState::kRunning;
    context_ = &context;
    rules_.resize(table_.size());
    reload(context.config);
    timer_ = context.timers.create([this] { tick(); });
    timer_->start(kTickInterval);
    return {};
}

void RuleModule::reload(const ModuleConfig& config) {
    if (context_ == nullptr) {
        return;
    }
    OptionReader options(config);
    for (std::size_t i = 0; i < table_.size(); ++i) {
        const RuleEntry& entry = table_[i];
        std::unique_ptr<Rule>& rule = rules_[i];
        if (entry.flag != RuleFlag::kNone &&
            !options.flag(flagName(entry), entry.flag == RuleFlag::kOn)) {
            // A disabled rule is destroyed without stop(), what it still decides is dropped.
            rule.reset();
            resolveOpen(context_->core.alerts, entry.type);
            continue;
        }
        if (!rule) {
            rule = entry.create(*context_, status_);
        }
        rule->configure(options, config);
    }
    status_.message = options.message();
}

void RuleModule::stop() {
    timer_.reset();
    for (const auto& rule : rules_) {
        if (rule) {
            rule->stop();
        }
    }
    rules_.clear();
    context_ = nullptr;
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
        if (rule) {
            rule->tick();
        }
    }
}

}  // namespace marmot
