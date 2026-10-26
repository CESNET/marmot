#include "daemon/time_sync.h"

#include <sys/stat.h>

#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "core/clock.h"
#include "core/core.h"
#include "core/timer.h"
#include "daemon/persistence.h"

namespace marmot {

bool SyncMarker::exists() const {
    struct stat info{};
    return stat(path_.c_str(), &info) == 0;
}

WallTimeFallback::WallTimeFallback(Core& core, TimerFactory& timers, const Clock& clock,
                                   SyncMarker marker, std::string state_dir)
    : core_(core),
      clock_(clock),
      marker_(std::move(marker)),
      state_dir_(std::move(state_dir)),
      timer_(timers.create([this] { check(); })) {}

void WallTimeFallback::start() {
    if (marker_.exists()) {
        // The sync happened before this start, so the time is right from the beginning.
        core_.onWallTimeUsable();
        return;
    }
    timer_->start(kDelay);
}

TimeState WallTimeFallback::state() const {
    if (marker_.exists()) {
        return TimeState::kSynced;
    }
    if (!waited_) {
        return TimeState::kWaiting;
    }
    return fallback_ ? TimeState::kFallback : TimeState::kUnusable;
}

std::optional<std::string> WallTimeFallback::warning() const {
    switch (state()) {
        case TimeState::kSynced:
            return std::nullopt;
        case TimeState::kFallback:
            return "time not synced, timestamps use the system clock";
        case TimeState::kWaiting:
            return "time not synced yet, nothing with times is stored";
        case TimeState::kUnusable:
            return "time not synced and earlier than the stored state, nothing is stored";
    }
    return std::nullopt;
}

void WallTimeFallback::check() {
    if (marker_.exists()) {
        return;
    }
    waited_ = true;
    const auto newest = newestStateFileTime(state_dir_);
    if (!newest || clock_.wallNow() >= *newest) {
        fallback_ = true;
        core_.onWallTimeUsable();
        return;
    }
    fallback_ = false;
    timer_->start(kDelay);
}

}  // namespace marmot
