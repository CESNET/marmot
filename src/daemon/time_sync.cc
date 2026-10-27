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
                                   SyncMarker marker, const Persistence& persistence)
    : core_(core),
      clock_(clock),
      marker_(std::move(marker)),
      persistence_(persistence),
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
    const StorageState storage = persistence_.health().storage;
    if (storage == StorageState::kIdle || storage == StorageState::kWaiting) {
        // The save time of the stored state is not known yet, and a clock that is behind it
        // must not be accepted.
        timer_->start(kStorageRetry);
        return;
    }
    waited_ = true;
    const auto saved = persistence_.health().previous_saved;
    if (!saved || clock_.wallNow() >= *saved) {
        fallback_ = true;
        core_.onWallTimeUsable();
        return;
    }
    fallback_ = false;
    timer_->start(kDelay);
}

}  // namespace marmot
