#pragma once

#include <chrono>

#include "core/clock.h"

namespace marmot::test {

// advance() moves both time lines, setWallTime() only the wall clock (like an NTP sync).
class ManualClock final : public Clock {
  public:
    // Non-zero monotonic time, wall time at the epoch (as before the first sync).
    ManualClock();
    ManualClock(MonotonicTime monotonic, WallTime wall);

    MonotonicTime monotonicNow() const noexcept override { return monotonic_; }
    WallTime wallNow() const noexcept override { return wall_; }

    // Aborts on a negative duration.
    void advance(std::chrono::nanoseconds duration);

    void setWallTime(WallTime wall) { wall_ = wall; }

  private:
    MonotonicTime monotonic_;
    WallTime wall_;
};

}  // namespace marmot::test
