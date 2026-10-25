#pragma once

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/inventory.h"
#include "core/subject.h"
#include "core/timer.h"

namespace marmot {

/// Owns the event bus, the Inventory and the AlertManager and runs their housekeeping.
///
/// A small composition root: the daemon and the scenario tests build one and feed observations
/// into the Inventory and conditions into the AlertManager.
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
    /// @param max_alerts Size of the alert history, at least 1.
    Core(const Clock& clock, TimerFactory& timers, Limits limits,
         std::move_only_function<void(const Alert&)> notify, size_t max_alerts = kDefaultMaxAlerts);

    Core(const Core&) = delete;
    Core& operator=(const Core&) = delete;
    ~Core() = default;

    EventBus bus;         ///< Delivers the domain events.
    Inventory inventory;  ///< What is known about the network.
    AlertManager alerts;  ///< The alert lifecycle.

    /// Corrects the times loaded before the wall clock was usable.
    ///
    /// Called by the housekeeping once, when the clock first reports a sync, and by whatever
    /// else decides the wall time is usable, such as a fallback. A sync after a fallback is
    /// still corrected: the correction is the change of the wall offset since the previous
    /// correction, or since construction for the first one. Until the first call devices are not
    /// aged out.
    void onWallTimeUsable();

    /// Tells whether onWallTimeUsable() has run.
    bool wallTimeUsable() const { return wall_time_usable_; }

    /// Removes a device and resolves the alerts about it.
    /// @return Whether the Inventory knew the device or its annotation.
    bool forgetDevice(const MacAddr& mac);

    /// Removes a switch and its ports and resolves the alerts about them.
    void removeSwitch(const SwitchId& id);

  private:
    /// Expires presence and alert holds and, once the wall time is usable, ages out.
    void housekeeping();

    const Clock& clock_;             ///< Reads the wall offset and the sync state.
    Duration offset_at_correction_;  ///< Wall offset at the last correction or at start.
    bool wall_time_usable_ = false;  ///< Set by onWallTimeUsable().
    bool sync_seen_ = false;         ///< Set when the housekeeping first sees a sync.
    std::unique_ptr<Timer> timer_;   ///< Fires every kHousekeepingInterval.
};

}  // namespace marmot
