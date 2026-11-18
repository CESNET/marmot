#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <utility>

#include "core/clock.h"
#include "core/timer.h"
#include "tests/support/manual_clock.h"

namespace marmot::test {

/// Timers driven by a ManualClock: they fire only inside advance().
///
/// The factory must outlive the timers it created.
class ManualTimerFactory final : public TimerFactory {
  public:
    /// Creates a factory whose timers follow @p clock.
    explicit ManualTimerFactory(ManualClock& clock) : clock_(clock) {}

    std::unique_ptr<Timer> create(std::move_only_function<void()> callback) override;

    /// Moves the clock forward by @p duration, firing the due timers on the way.
    ///
    /// Timers fire in due-time order, first armed first on ties. The clock is set to the due time
    /// before each callback and to the end time afterwards. Callbacks may start, stop and create
    /// timers. A timer armed to fire before the end time fires in the same call, so a callback
    /// that re-arms its timer with a zero delay never lets advance() return.
    void advance(Duration duration);

    /// Returns the number of armed timers.
    size_t armed() const;

  private:
    class ManualTimer;

    /// Orders pending timers: due time, then arming order.
    using Key = std::pair<TimePoint, uint64_t>;

    ManualClock& clock_;                   ///< Moved by advance().
    std::map<Key, ManualTimer*> pending_;  ///< Armed timers.
    uint64_t next_order_ = 0;              ///< Arming counter.
};

}  // namespace marmot::test
