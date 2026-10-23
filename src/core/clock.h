#pragma once

#include <chrono>

namespace marmot {

// Monotonic time for durations. Wall time, wrong until the first NTP sync, only for labels.
class Clock {
  public:
    using MonotonicTime = std::chrono::steady_clock::time_point;
    using WallTime = std::chrono::system_clock::time_point;

    // Passed by reference (copying would slice).
    Clock(const Clock&) = delete;
    Clock& operator=(const Clock&) = delete;
    virtual ~Clock();

    virtual MonotonicTime monotonicNow() const noexcept = 0;
    virtual WallTime wallNow() const noexcept = 0;

  protected:
    Clock() = default;
};

class SystemClock final : public Clock {
  public:
    MonotonicTime monotonicNow() const noexcept override;
    WallTime wallNow() const noexcept override;
};

}  // namespace marmot
