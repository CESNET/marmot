#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "core/clock.h"
#include "core/core.h"
#include "core/timer.h"
#include "daemon/persistence.h"

namespace marmot {

/// The file that the NTP hotplug script creates when the time was set by a sync.
///
/// It is in a tmpfs, so it is gone after a reboot, when the time has to be synced again.
class SyncMarker {
  public:
    /// Names the marker file @p path.
    explicit SyncMarker(std::string path) : path_(std::move(path)) {}

    /// Tells whether the marker file exists.
    bool exists() const;

    /// Returns the path of the file.
    const std::string& path() const { return path_; }

  private:
    std::string path_;  ///< The marker file.
};

/// Where the wall time stands, for the status.
enum class TimeState : uint8_t {
    kSynced,    ///< A sync set the time (the marker exists).
    kWaiting,   ///< No sync yet, and not long enough to give up waiting.
    kFallback,  ///< No sync for an hour, and the time is later than the stored state, so it counts.
    kUnusable,  ///< No sync for an hour, and the time is earlier than the stored state.
};

/// Makes the wall time usable when NTP does not come.
///
/// A router without a time source (no network, no NTP) would never persist anything. After an
/// hour without a sync, the wall time counts as usable if it is not earlier than the newest save
/// time recorded in the headers of the stored inventory and alert files, which a clock that
/// restarted from a far past would be.
/// Otherwise nothing is persisted and the status warns, and the check is repeated every hour. A
/// sync that comes later is handled by the Core, which corrects the times once more.
class WallTimeFallback {
  public:
    /// How long the manager waits for a sync before it looks at the stored state.
    static constexpr Duration kDelay = std::chrono::hours{1};
    /// How long the check waits again if the storage is not loaded yet.
    static constexpr Duration kStorageRetry = std::chrono::minutes{1};

    /// Creates the check against the save time that @p persistence loaded. Nothing happens before
    /// start().
    WallTimeFallback(Core& core, TimerFactory& timers, const Clock& clock, SyncMarker marker,
                     const Persistence& persistence);

    WallTimeFallback(const WallTimeFallback&) = delete;
    WallTimeFallback& operator=(const WallTimeFallback&) = delete;
    ~WallTimeFallback() = default;

    /// Makes the time usable at once if a sync happened already, else starts to wait.
    void start();

    /// Returns where the wall time stands.
    TimeState state() const;

    /// Returns the warning for the status, std::nullopt once a sync set the time.
    std::optional<std::string> warning() const;

  private:
    /// Looks at the save time of the stored state when the waiting is over.
    void check();

    Core& core_;                      ///< Told when the wall time is usable.
    const Clock& clock_;              ///< The wall time to compare.
    SyncMarker marker_;               ///< Tells about a sync.
    const Persistence& persistence_;  ///< Knows the save time of the stored state.
    std::unique_ptr<Timer> timer_;    ///< Fires when it is time to look.
    bool waited_ = false;             ///< Set when the hour passed without a sync.
    bool fallback_ = false;           ///< Set when the fallback made the time usable.
};

}  // namespace marmot
