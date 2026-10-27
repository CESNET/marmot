#include "daemon/time_sync.h"

#include <sys/stat.h>

#include <optional>
#include <string>
#include <utility>

#include "core/clock.h"
#include "core/core.h"
#include "daemon/persistence.h"

namespace marmot {

bool SyncMarker::exists() const {
    struct stat info{};
    return stat(path_.c_str(), &info) == 0;
}

TimeSync::TimeSync(Core& core, const Clock& clock, SyncMarker marker,
                   const Persistence& persistence)
    : core_(core), clock_(clock), marker_(std::move(marker)), persistence_(persistence) {}

TimeSync::~TimeSync() { core_.setBeforeHousekeeping(nullptr); }

void TimeSync::start() {
    if (marker_.exists()) {
        // The sync happened before this start, so the time is right from the beginning.
        synced_ = true;
        core_.onWallTimeUsable();
        return;
    }
    check_at_ = clock_.monotonicNow() + kDelay;
    core_.setBeforeHousekeeping([this] { poll(); });
}

TimeState TimeSync::state() const {
    if (synced_) {
        return TimeState::kSynced;
    }
    if (!waited_) {
        return TimeState::kWaiting;
    }
    return fallback_ ? TimeState::kFallback : TimeState::kUnusable;
}

std::optional<std::string> TimeSync::warning() const {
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

void TimeSync::poll() {
    if (synced_) {
        return;
    }
    if (marker_.exists()) {
        // Also after a fallback: the sync moves the wall offset, so the times are corrected again.
        synced_ = true;
        core_.onWallTimeUsable();
        return;
    }
    if (!fallback_ && clock_.monotonicNow() >= check_at_) {
        check();
    }
}

void TimeSync::check() {
    const StorageState storage = persistence_.health().storage;
    if (storage == StorageState::kIdle || storage == StorageState::kWaiting) {
        // The save time of the stored state is not known yet, and a clock that is behind it
        // must not be accepted. The next housekeeping looks again.
        return;
    }
    waited_ = true;
    const auto saved = persistence_.health().previous_saved;
    if (!saved || clock_.wallNow() >= *saved) {
        fallback_ = true;
        core_.onWallTimeUsable();
        return;
    }
    check_at_ = clock_.monotonicNow() + kDelay;
}

}  // namespace marmot
