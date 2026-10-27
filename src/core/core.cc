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
    // Only the first call starts the learning, a later sync does not move it.
    if (!learning_start_) {
        learning_start_ = clock_.wallNow();
    }
    clampLearningStart();
}

void Core::restoreLearningStart(Clock::WallTime start) {
    learning_start_ = start;
    clampLearningStart();
}

void Core::clampLearningStart() {
    if (wall_time_usable_ && learning_start_ && *learning_start_ > clock_.wallNow()) {
        learning_start_ = clock_.wallNow();
    }
}

bool Core::learning() const {
    return !wall_time_usable_ || !learning_start_ ||
           clock_.wallNow() < *learning_start_ + kLearningPeriod;
}

void Core::housekeeping() {
    if (before_housekeeping_) {
        before_housekeeping_();
    }
    inventory.expire();
    alerts.expire();
    if (wall_time_usable_) {
        inventory.age();
    }
    timer_->start(kHousekeepingInterval);
}

}  // namespace marmot
