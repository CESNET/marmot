#include "core/core.h"

#include <cstddef>
#include <functional>
#include <utility>

#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "core/subject.h"
#include "core/timer.h"

namespace marmot {

Core::Core(const Clock& clock, TimerFactory& timers, const Limits& limits,
           std::move_only_function<void(const Alert&)> notify, IdSource ids, size_t max_alerts)
    : inventory(clock, bus, limits),
      alerts(clock, std::move(notify), max_alerts, std::move(ids)),
      clock_(clock),
      offset_at_correction_(clock.wallOffset()),
      timer_(timers.create([this] { housekeeping(); })) {
    timer_->start(kHousekeepingInterval);
    inventory.setRemovalHook([this](const Subject& subject) { alerts.resolveSubject(subject); });
}

void Core::onWallTimeUsable() {
    const Duration offset = clock_.wallOffset();
    const Duration correction = offset - offset_at_correction_;
    inventory.correctTimes(correction);
    alerts.correctTimes(correction);
    offset_at_correction_ = offset;
    wall_time_usable_ = true;
}

void Core::housekeeping() {
    // Once per sync, even if a fallback already made the wall time usable: the sync moves the
    // wall offset.
    if (clock_.wallSynced() && !sync_seen_) {
        sync_seen_ = true;
        onWallTimeUsable();
    }
    inventory.expire();
    alerts.expire();
    if (wall_time_usable_) {
        inventory.age();
    }
    timer_->start(kHousekeepingInterval);
}

}  // namespace marmot
