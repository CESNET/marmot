#include "modules/analyzers/link_rules.h"

#include <chrono>
#include <expected>
#include <memory>
#include <string>

#include "core/clock.h"
#include "core/module.h"
#include "core/option_reader.h"

namespace marmot {

namespace {

/// How often the rules that look at the state run.
constexpr Duration kTickInterval = std::chrono::minutes{1};

}  // namespace

LinkRules::Rules::Rules(Context& context, ModuleStatus& status)
    : port_down(context, status),
      speed_changed(context, status),
      wan_down(context, status),
      error_rate(context, status),
      device_moved(context, status) {}

std::expected<void, std::string> LinkRules::start(Context& context) {
    status_ = ModuleStatus{};
    status_.state = ModuleState::kRunning;
    rules_.emplace(context, status_);
    reload(context.config);
    timer_ = context.timers.create([this] { tick(); });
    timer_->start(kTickInterval);
    return {};
}

void LinkRules::reload(const ModuleConfig& config) {
    if (!rules_) {
        return;
    }
    OptionReader options(config);
    rules_->port_down.configure(options, config);
    rules_->speed_changed.configure(options, config);
    rules_->wan_down.configure(options, config);
    rules_->error_rate.configure(options, config);
    rules_->device_moved.configure(options, config);
    status_.message = options.message();
}

void LinkRules::stop() {
    timer_.reset();
    rules_.reset();
    status_.state = ModuleState::kStopped;
}

ModuleStatus LinkRules::status() const { return status_; }

void LinkRules::tick() {
    timer_->start(kTickInterval);
    if (!rules_) {
        return;
    }
    rules_->port_down.tick();
    rules_->speed_changed.tick();
    rules_->wan_down.tick();
    rules_->error_rate.tick();
}

}  // namespace marmot
