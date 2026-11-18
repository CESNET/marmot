#include "tests/support/manual_timer.h"

#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <utility>

#include "core/clock.h"
#include "core/contract.h"
#include "core/timer.h"

namespace marmot::test {

/// A timer that the factory fires from advance().
class ManualTimerFactory::ManualTimer final : public Timer {
  public:
    /// Creates a stopped timer of @p factory that calls @p callback when it fires.
    ManualTimer(ManualTimerFactory& factory, std::move_only_function<void()> callback)
        : factory_(factory), callback_(std::move(callback)) {}

    ~ManualTimer() override { stop(); }

    ManualTimer(const ManualTimer&) = delete;
    ManualTimer& operator=(const ManualTimer&) = delete;

    void start(Duration delay) override {
        stop();
        key_ = Key{factory_.clock_.monotonicNow() + delay, factory_.next_order_++};
        factory_.pending_.emplace(*key_, this);
    }

    void stop() override {
        if (key_) {
            factory_.pending_.erase(*key_);
            key_.reset();
        }
    }

    /// Disarms and calls the callback.
    void fire() {
        key_.reset();
        callback_();
    }

  private:
    ManualTimerFactory& factory_;               ///< Owner of the pending set.
    std::move_only_function<void()> callback_;  ///< Called on fire().
    std::optional<Key> key_;                    ///< Set while armed.
};

std::unique_ptr<Timer> ManualTimerFactory::create(std::move_only_function<void()> callback) {
    return std::make_unique<ManualTimer>(*this, std::move(callback));
}

size_t ManualTimerFactory::armed() const { return pending_.size(); }

void ManualTimerFactory::advance(Duration duration) {
    if (duration < Duration::zero()) {
        contractViolation("ManualTimerFactory::advance(): negative duration");
    }
    const TimePoint end = clock_.monotonicNow() + duration;
    while (!pending_.empty() && pending_.begin()->first.first <= end) {
        const auto first = pending_.begin();
        const TimePoint due = first->first.first;
        ManualTimer* timer = first->second;
        pending_.erase(first);
        if (due > clock_.monotonicNow()) {
            clock_.advance(due - clock_.monotonicNow());
        }
        timer->fire();
    }
    clock_.advance(end - clock_.monotonicNow());
}

}  // namespace marmot::test
