#include "core/core.h"

#include <cstddef>
#include <functional>
#include <utility>
#include <variant>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/events.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/subject.h"
#include "core/timer.h"

namespace marmot {

namespace {

/// Tells whether the open alert @p alert was reported from @p input, by its type and subject.
bool reportedFrom(Input input, const Alert& alert) {
    const auto* port = std::get_if<PortRef>(&alert.subject);
    switch (alert.type) {
        case AlertType::kPortDown:
        case AlertType::kSpeedChanged:
        case AlertType::kErrorRate:
            return port != nullptr && inputOf(*port) == input;
        case AlertType::kWanDown:
        case AlertType::kWanSaturated:
            return input == Input::kRouterLinks &&
                   std::holds_alternative<NetworkName>(alert.subject);
        case AlertType::kIpWithoutLease:
            return input == Input::kLeases;
        default:
            return false;
    }
}

}  // namespace

Core::Core(const Clock& clock, TimerFactory& timers, const Limits& limits,
           std::move_only_function<void(const Alert&, AlertEvent)> notify, IdSource ids,
           size_t max_alerts)
    : inventory(clock, bus, limits),
      alerts(clock, std::move(notify), max_alerts, std::move(ids)),
      clock_(clock),
      offset_at_correction_(clock.wallOffset()),
      timer_(timers.create([this] { housekeeping(); })) {
    timer_->start(kHousekeepingInterval);
    inventory.setRemovalHook([this](const Subject& subject) { alerts.resolveSubject(subject); });
}

void Core::setInputAvailable(Input input, bool available) {
    if (!inventory.setInputAvailable(input, available)) {
        return;
    }
    alerts.resolveUntracked([input](const Alert& alert) { return reportedFrom(input, alert); });
    bus.publish(InputReleased{.input = input});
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
