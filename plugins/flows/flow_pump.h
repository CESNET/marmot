#pragma once

#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <utility>

#include "core/timer.h"
#include "flows/flow_reader.h"
#include "flows/flow_record.h"
#include "openwrt/uloop.h"

namespace marmot::flows {

/// Hands the batches of a FlowReader to a consumer on the main loop.
///
/// It watches the event descriptor of the reader. One turn of the loop passes at most the budget
/// of records on, so that a flood of flows does not starve the other work of the loop. If records
/// remain, a timer without a delay continues after the loop did its other work.
///
/// It must be destroyed before the reader, and the Uloop must exist while it does.
class FlowPump {
  public:
    /// How many records one turn of the loop passes on.
    static constexpr size_t kBudget = 1024;

    /// Receives a slice of a batch, valid during the call.
    ///
    /// It runs from the loop and must not destroy the pump, which still uses its state afterwards.
    using Consumer = std::move_only_function<void(std::span<const FlowRecord>)>;

    /// Watches @p reader, and calls @p consumer from the loop, @p budget records at most per turn.
    ///
    /// The reader outlives the pump, the timers of @p timers must be run by the same loop.
    static std::expected<std::unique_ptr<FlowPump>, std::string> create(FlowReader& reader,
                                                                        TimerFactory& timers,
                                                                        Consumer consumer,
                                                                        size_t budget = kBudget);

    FlowPump(const FlowPump&) = delete;
    FlowPump& operator=(const FlowPump&) = delete;
    ~FlowPump() = default;

  private:
    /// Creates a pump that does not watch anything yet.
    FlowPump(FlowReader& reader, Consumer consumer, size_t budget)
        : reader_(reader), consumer_(std::move(consumer)), budget_(budget) {}

    /// Called when the event descriptor is readable.
    void onReadable();

    /// Passes up to budget_ records on, and arms the timer if more are waiting.
    void process();

    FlowReader& reader_;                  ///< Where the batches come from.
    Consumer consumer_;                   ///< Gets the records.
    size_t budget_;                       ///< Records per turn of the loop.
    std::unique_ptr<FlowBatch> current_;  ///< The batch that is being passed on, if any.
    size_t position_ = 0;                 ///< How much of the current batch was passed on.
    std::unique_ptr<Timer> timer_;        ///< Continues without a delay when the budget ran out.
    std::unique_ptr<UloopFd> watch_;      ///< Watches the event descriptor.
};

}  // namespace marmot::flows
