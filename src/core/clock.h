#pragma once

#include <chrono>
#include <functional>
#include <utility>

/// The domain model and logic of the Marmot daemon, free of OpenWrt libraries.
namespace marmot {

/// The difference of two time points, in steady-clock ticks.
using Duration = std::chrono::steady_clock::duration;

/// Monotonic time for durations, and wall time only for labels.
///
/// Wall time is wrong until the first NTP sync. A wall time is converted to and from a
/// monotonic one with the current offset between the two lines.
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

    /// Tells whether the wall time was set by an external sync since start.
    virtual bool wallSynced() const noexcept = 0;

    /// Returns wall time minus monotonic time, now.
    ///
    /// Changes whenever the wall clock steps, so it is only an estimate before the sync.
    Duration wallOffset() const;

    /// Converts a monotonic time to wall time with the current offset.
    WallTime toWall(MonotonicTime time) const;

    /// Converts a wall time to monotonic time with the current offset.
    MonotonicTime fromWall(WallTime time) const;

  protected:
    Clock() = default;
};

/// The type of all domain times. Wall time is derived with Clock::toWall().
using TimePoint = Clock::MonotonicTime;

/// The clock of the running system.
class SystemClock final : public Clock {
  public:
    /// Creates the clock. @p synced tells whether the wall time was set by a sync, which only
    /// the daemon knows (it is not set without one, and the wall time is then never synced).
    explicit SystemClock(std::function<bool()> synced = nullptr) : synced_(std::move(synced)) {}

    MonotonicTime monotonicNow() const noexcept override;
    WallTime wallNow() const noexcept override;

    /// Returns what the predicate of the constructor says, false without one.
    bool wallSynced() const noexcept override;

  private:
    std::function<bool()> synced_;  ///< The sync source, may be empty.
};

}  // namespace marmot
