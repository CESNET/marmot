#include "flows/flow_pump.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <utility>

#include "core/timer.h"
#include "flows/flow_reader.h"
#include "flows/flow_record.h"
#include "openwrt/uloop.h"

namespace marmot::flows {

std::expected<std::unique_ptr<FlowPump>, std::string> FlowPump::create(FlowReader& reader,
                                                                       TimerFactory& timers,
                                                                       Consumer consumer,
                                                                       size_t budget) {
    std::unique_ptr<FlowPump> pump(new FlowPump(reader, std::move(consumer), budget));
    FlowPump* raw = pump.get();
    pump->timer_ = timers.create([raw] { raw->process(); });
    auto watch = UloopFd::add(reader.eventFd(), [raw] { raw->onReadable(); });
    if (!watch) {
        return std::unexpected(std::move(watch.error()));
    }
    pump->watch_ = std::move(*watch);
    return pump;
}

void FlowPump::onReadable() {
    // Cleared before the queue is looked at, so that a batch queued meanwhile signals again.
    reader_.clearEvent();
    process();
}

void FlowPump::process() {
    size_t budget = budget_;
    while (budget > 0) {
        if (!current_) {
            current_ = reader_.take();
            position_ = 0;
            if (!current_) {
                return;
            }
        }
        const size_t count = std::min(budget, current_->size() - position_);
        consumer_(std::span<const FlowRecord>(*current_).subspan(position_, count));
        position_ += count;
        budget -= count;
        if (position_ == current_->size()) {
            current_.reset();
        }
    }
    // The budget is spent, what is left goes on after the other work of the loop.
    timer_->start(std::chrono::seconds{0});
}

}  // namespace marmot::flows
