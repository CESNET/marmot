#pragma once

#include <chrono>

#include "core/clock.h"

/// Fakes and helpers for testing the code in `marmot`.
namespace marmot::test {

/// A clock driven by the test.
///
/// advance() moves both time lines, setWallTime() only the wall clock (like an NTP sync).
class ManualClock final : public Clock {
  public:
    /// Starts at a non-zero monotonic time and wall time at the epoch (as before the first
    /// sync).
    ManualClock();

    /// Starts at the given times.
    ManualClock(MonotonicTime monotonic, WallTime wall);

    MonotonicTime monotonicNow() const noexcept override { return monotonic_; }
    WallTime wallNow() const noexcept override { return wall_; }

    /// Moves both time lines forward. Aborts on a negative duration.
    void advance(std::chrono::nanoseconds duration);

    /// Steps the wall clock only.
    void setWallTime(WallTime wall) { wall_ = wall; }

  private:
    MonotonicTime monotonic_;  ///< Current monotonic time.
    WallTime wall_;            ///< Current wall time.
};

}  // namespace marmot::test
