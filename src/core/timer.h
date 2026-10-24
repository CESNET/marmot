#pragma once

#include <functional>
#include <memory>

#include "core/clock.h"

namespace marmot {

/// A one-shot timer. Destroying it cancels a pending shot.
///
/// A callback must not destroy its own timer, but it may re-arm it.
class Timer {
  public:
    // Passed by pointer (copying would slice).
    Timer(const Timer&) = delete;
    Timer& operator=(const Timer&) = delete;
    virtual ~Timer();

    /// Arms the timer to fire once after @p delay, replacing a pending shot.
    virtual void start(Duration delay) = 0;

    /// Cancels a pending shot. Does nothing if none is pending.
    virtual void stop() = 0;

  protected:
    Timer() = default;
};

/// Creates timers that run on the main loop.
class TimerFactory {
  public:
    // Passed by reference (copying would slice).
    TimerFactory(const TimerFactory&) = delete;
    TimerFactory& operator=(const TimerFactory&) = delete;
    virtual ~TimerFactory();

    /// Creates a stopped timer that calls @p callback on the main loop when it fires.
    ///
    /// The callback may start or stop any timer, including its own.
    virtual std::unique_ptr<Timer> create(std::move_only_function<void()> callback) = 0;

  protected:
    TimerFactory() = default;
};

}  // namespace marmot
