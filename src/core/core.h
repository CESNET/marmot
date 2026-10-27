#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <utility>

#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/inventory.h"
#include "core/timer.h"

namespace marmot {

/// Owns the event bus, the Inventory and the AlertManager and runs their housekeeping.
///
/// A small composition root: the daemon and the scenario tests build one and feed observations
/// into the Inventory and conditions into the AlertManager. Whatever leaves the Inventory, for
/// whatever reason, has the alerts about it resolved (and notified) at that moment.
class Core {
  public:
    /// How often the housekeeping runs.
    static constexpr Duration kHousekeepingInterval = std::chrono::minutes{1};

    /// How long after the first use of the wall time new devices are learned without an alert.
    static constexpr Duration kLearningPeriod = std::chrono::hours{24};

    /// Default size of the alert history.
    static constexpr size_t kDefaultMaxAlerts = 1000;

    /// Creates the core and starts the housekeeping timer.
    /// @param clock Source of the times and of the wall offset.
    /// @param timers Creates the housekeeping timer.
    /// @param limits Size limits of the Inventory.
    /// @param notify Receives the alerts that open and the resolutions to send.
    /// @param ids Source of the alert ids, randomId() outside of tests.
    /// @param max_alerts Size of the alert history, at least 1.
    Core(const Clock& clock, TimerFactory& timers, const Limits& limits,
         std::move_only_function<void(const Alert&)> notify, IdSource ids,
         size_t max_alerts = kDefaultMaxAlerts);

    Core(const Core&) = delete;
    Core& operator=(const Core&) = delete;
    ~Core() = default;

    EventBus bus;         ///< Delivers the domain events.
    Inventory inventory;  ///< What is known about the network.
    AlertManager alerts;  ///< The alert lifecycle.

    /// Returns the start that the times loaded before the wall time is usable must lie before.
    ///
    /// It is the earliest start of the Inventory and the AlertManager, the limits that the
    /// correction of the times is applied before.
    TimePoint started() const { return std::min(inventory.started(), alerts.started()); }

    /// Sets what the housekeeping calls first, before it expires and ages, or nothing if empty.
    ///
    /// The daemon uses it to look for the time sync, so that a correction of the times comes
    /// before the ageing, whatever the timer order.
    void setBeforeHousekeeping(std::move_only_function<void()> hook) {
        before_housekeeping_ = std::move(hook);
    }

    /// Tells the wall offset that the times about to be loaded are converted with.
    ///
    /// Call it before loading saved state with a clock that has that offset, so that the first
    /// correction is the change of the wall offset since the load, not since the construction.
    /// The offset must be such that every loaded time lies before started(). It only matters
    /// before the first correction (see onWallTimeUsable()): after that, the offset to use for
    /// loading is the current wall offset of the clock.
    void setLoadOffset(Duration offset) { offset_at_correction_ = offset; }

    /// Corrects the times loaded before the wall clock was usable.
    ///
    /// Called by whatever decides the wall time is usable, such as the sync of the daemon or its
    /// fallback. A sync after a fallback is still corrected: the correction is the change of the
    /// wall offset since the previous correction, or since setLoadOffset() or the construction for
    /// the first one. Until the first call devices are not aged out.
    void onWallTimeUsable();

    /// Tells whether onWallTimeUsable() has run.
    bool wallTimeUsable() const { return wall_time_usable_; }

    /// Tells whether new devices are still being learned.
    ///
    /// True until the wall time is usable and a learning start is known, and then for
    /// kLearningPeriod after that start.
    bool learning() const;

    /// Returns the wall time that the learning period started at, if it is known.
    ///
    /// The first onWallTimeUsable() sets it if none is known, and restoreLearningStart() replaces
    /// it. A start that lies after the wall time is moved back to it.
    std::optional<Clock::WallTime> learningStart() const { return learning_start_; }

    /// Sets the learning start that an earlier run saved, replacing the one that
    /// onWallTimeUsable() set before the load. It stays a wall time, the corrections of the times
    /// do not move it.
    void restoreLearningStart(Clock::WallTime start);

  private:
    /// Moves a learning start that lies after the wall time back to it, once the wall time is
    /// usable. An RTC that was ahead, or a saved start of a clock that was ahead, would otherwise
    /// extend the learning.
    void clampLearningStart();

    /// Calls the hook, expires presence and alert holds and, once the wall time is usable, ages
    /// out.
    void housekeeping();

    const Clock& clock_;             ///< Reads the wall offset.
    Duration offset_at_correction_;  ///< Wall offset at the last correction, the load or start.
    bool wall_time_usable_ = false;  ///< Set by onWallTimeUsable().
    /// When the learning period started, set once.
    std::optional<Clock::WallTime> learning_start_;
    /// Called first by the housekeeping, may be empty.
    std::move_only_function<void()> before_housekeeping_;
    std::unique_ptr<Timer> timer_;  ///< Fires every kHousekeepingInterval.
};

}  // namespace marmot
