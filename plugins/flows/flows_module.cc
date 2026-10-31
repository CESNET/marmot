#include "flows/flows_module.h"

#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>

#include "core/module.h"
#include "flows/enrichment.h"
#include "flows/flow_pump.h"
#include "flows/flow_reader.h"
#include "flows/flow_record.h"
#include "flows/unirec.h"

namespace marmot::flows {

std::expected<void, std::string> FlowsModule::start(Context& context) {
    start_error_.clear();
    last_data_.reset();
    // The check uses libunirec, which is not thread safe, so it comes before the thread starts.
    if (const auto table = checkUnirecTable(); !table) {
        state_ = ModuleState::kError;
        start_error_ = table.error();
        return std::unexpected(start_error_);
    }
    auto reader = FlowReader::create(ifc_spec_);
    if (!reader) {
        state_ = ModuleState::kError;
        start_error_ = reader.error();
        return std::unexpected(start_error_);
    }
    reader_ = std::move(*reader);
    auto pump = FlowPump::create(*reader_, context.timers,
                                 [this, &context](std::span<const FlowRecord> flows) {
                                     enrichInventory(context.core.inventory, flows);
                                     last_data_ = context.clock.monotonicNow();
                                 });
    if (!pump) {
        reader_.reset();
        state_ = ModuleState::kError;
        start_error_ = pump.error();
        return std::unexpected(start_error_);
    }
    pump_ = std::move(*pump);
    state_ = ModuleState::kRunning;
    return {};
}

void FlowsModule::reload(const ModuleConfig& /*config*/) {}

void FlowsModule::stop() {
    // The pump goes first, it uses the descriptor of the reader.
    pump_.reset();
    reader_.reset();
    state_ = ModuleState::kStopped;
}

ModuleStatus FlowsModule::status() const {
    ModuleStatus status{
        .state = state_, .last_data = last_data_, .message = start_error_, .counters = {}};
    if (reader_) {
        std::string error = reader_->error();
        if (!error.empty()) {
            status.state = ModuleState::kError;
        }
        status.message = error.empty() ? reader_->note() : std::move(error);
        status.counters = {{"records", reader_->records()},
                           {"dropped", reader_->dropped()},
                           {"malformed", reader_->malformed()}};
    }
    return status;
}

}  // namespace marmot::flows
