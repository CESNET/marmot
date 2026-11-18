#include "modules/analyzers/inventory_rules.h"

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

InventoryRules::Rules::Rules(Context& context, ModuleStatus& status)
    : new_device(context, status),
      device_gone(context, status),
      ip_without_lease(context, status),
      new_open_port(context, status) {}

std::expected<void, std::string> InventoryRules::start(Context& context) {
    status_ = ModuleStatus{};
    status_.state = ModuleState::kRunning;
    rules_.emplace(context, status_);
    reload(context.config);
    timer_ = context.timers.create([this] { tick(); });
    timer_->start(kTickInterval);
    return {};
}

void InventoryRules::reload(const ModuleConfig& config) {
    if (!rules_) {
        return;
    }
    OptionReader options(config);
    rules_->new_device.configure(options, config);
    rules_->device_gone.configure(options, config);
    rules_->ip_without_lease.configure(options, config);
    rules_->new_open_port.configure(options, config);
    status_.message = options.message();
}

void InventoryRules::stop() {
    if (rules_) {
        rules_->new_device.stop();
    }
    timer_.reset();
    rules_.reset();
    status_.state = ModuleState::kStopped;
}

ModuleStatus InventoryRules::status() const { return status_; }

void InventoryRules::tick() {
    timer_->start(kTickInterval);
    if (!rules_) {
        return;
    }
    rules_->new_device.tick();
    rules_->device_gone.tick();
    rules_->ip_without_lease.tick();
}

}  // namespace marmot
