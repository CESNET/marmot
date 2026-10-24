#pragma once

#include <chrono>

/// The domain model and logic of the Marmot daemon, free of OpenWrt libraries.
namespace marmot {

/// Monotonic time for durations, and wall time only for labels.
///
/// Wall time is wrong until the first NTP sync.
class Clock {
  public:
    using MonotonicTime = std::chrono::steady_clock::time_point;  ///< Never steps backwards.
    using WallTime = std::chrono::system_clock::time_point;       ///< May step at any time.

    // Passed by reference (copying would slice).
    Clock(const Clock&) = delete;
    Clock& operator=(const Clock&) = delete;
    virtual ~Clock();

    /// Returns the current monotonic time.
    virtual MonotonicTime monotonicNow() const noexcept = 0;

    /// Returns the current wall time.
    virtual WallTime wallNow() const noexcept = 0;

  protected:
    Clock() = default;
};

/// The clock of the running system.
class SystemClock final : public Clock {
  public:
    MonotonicTime monotonicNow() const noexcept override;
    WallTime wallNow() const noexcept override;
};

}  // namespace marmot
