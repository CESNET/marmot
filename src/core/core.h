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
#include "core/input.h"
#include "core/inventory.h"
#include "core/timer.h"

namespace marmot {

/// The mute of the notifications that the user set. While it holds, the channels send nothing,
/// and the system log and the alert history still get everything.
struct Mute {
    /// When it ends, or std::nullopt for a mute until the user lifts it.
    ///
    /// It is compared with the wall clock as it is, also before the time sync. The clock is then
    /// usually behind, which only keeps the mute until the sync moves the clock on.
    std::optional<Clock::WallTime> until;

    /// Tells whether the mute still holds at @p now.
    bool holds(Clock::WallTime now) const { return !until || now < *until; }

    /// Compares all fields.
    bool operator==(const Mute&) const = default;
};

/// Owns the event bus, the Inventory and the AlertManager and runs their housekeeping.
///
/// A small composition root: the daemon and the scenario tests build one and feed observations
/// into the Inventory and conditions into the AlertManager. Whatever leaves the Inventory, for
/// whatever reason, has the alerts about it resolved (and notified) at that moment.
class Core {
  public:
    /// How often the housekeeping runs.
    static constexpr Duration kHousekeepingInterval = std::chrono::minutes{1};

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
         std::move_only_function<void(const Alert&, AlertEvent)> notify, IdSource ids,
         size_t max_alerts = kDefaultMaxAlerts);

    Core(const Core&) = delete;
    Core& operator=(const Core&) = delete;
    ~Core() = default;

    EventBus bus;              ///< Delivers the domain events.
    Inventory inventory;       ///< What is known about the network.
    AlertManager alerts;       ///< The alert lifecycle.
    std::optional<Mute> mute;  ///< The mute that the user set, if any.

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

    /// Sets whether the source of @p input runs, and releases the input if it stopped.
    ///
    /// A rule never decides on data whose source does not run. So when the input goes from
    /// available to unavailable, its live state in the Inventory becomes unknown
    /// (Inventory::setInputAvailable()), the open alerts that were reported from it are closed as
    /// untracked, and InputReleased is published, which tells the rules to drop what they keep.
    /// The history stays. The daemon calls it when the configuration changes and at the start,
    /// never at the shutdown, so that open alerts carry over a restart. An input that becomes
    /// available again needs nothing else, fresh reports make its state known.
    void setInputAvailable(Input input, bool available);

    /// Tells whether onWallTimeUsable() has run.
    bool wallTimeUsable() const { return wall_time_usable_; }

  private:
    /// Calls the hook, expires presence and alert holds and, once the wall time is usable, ages
    /// out.
    void housekeeping();

    const Clock& clock_;             ///< Reads the wall offset.
    Duration offset_at_correction_;  ///< Wall offset at the last correction, the load or start.
    bool wall_time_usable_ = false;  ///< Set by onWallTimeUsable().
    /// Called first by the housekeeping, may be empty.
    std::move_only_function<void()> before_housekeeping_;
    std::unique_ptr<Timer> timer_;  ///< Fires every kHousekeepingInterval.
};

}  // namespace marmot
