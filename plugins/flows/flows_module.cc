#include "flows/flows_module.h"

#include <expected>
#include <optional>
#include <string>

#include "core/module.h"
#include "flows/unirec.h"

namespace marmot::flows {

std::expected<void, std::string> FlowsModule::start(Context& /*context*/) {
    if (const auto table = checkUnirecTable(); !table) {
        return std::unexpected(table.error());
    }
    state_ = ModuleState::kRunning;
    return {};
}

void FlowsModule::reload(const ModuleConfig& /*config*/) {}

void FlowsModule::stop() { state_ = ModuleState::kStopped; }

ModuleStatus FlowsModule::status() const {
    return ModuleStatus{.state = state_, .last_data = std::nullopt, .message = "", .counters = {}};
}

}  // namespace marmot::flows
