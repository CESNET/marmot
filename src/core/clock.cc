#include "core/clock.h"

#include <chrono>

namespace marmot {

// Out of line, so that plugins do not get weak copies of the vtable.
Clock::~Clock() = default;

Clock::MonotonicTime SystemClock::monotonicNow() const noexcept {
    return std::chrono::steady_clock::now();
}

Clock::WallTime SystemClock::wallNow() const noexcept { return std::chrono::system_clock::now(); }

bool SystemClock::wallSynced() const noexcept { return synced_ && synced_(); }

Duration Clock::wallOffset() const {
    return wallNow().time_since_epoch() - monotonicNow().time_since_epoch();
}

Clock::WallTime Clock::toWall(MonotonicTime time) const {
    return WallTime{
        std::chrono::duration_cast<WallTime::duration>(time.time_since_epoch() + wallOffset())};
}

Clock::MonotonicTime Clock::fromWall(WallTime time) const {
    return MonotonicTime{std::chrono::duration_cast<MonotonicTime::duration>(
        time.time_since_epoch() - wallOffset())};
}

}  // namespace marmot
