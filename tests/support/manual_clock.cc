#include "tests/support/manual_clock.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>

#include "core/clock.h"

namespace marmot::test {

using std::chrono::hours;

ManualClock::ManualClock() : ManualClock(MonotonicTime{hours{1}}, WallTime{}) {}

ManualClock::ManualClock(MonotonicTime monotonic, WallTime wall)
    : monotonic_(monotonic), wall_(wall) {}

void ManualClock::advance(Duration duration) {
    // Not assert(), which NDEBUG removes.
    if (duration < Duration::zero()) {
        std::fputs("ManualClock::advance(): negative duration\n", stderr);
        std::abort();
    }
    monotonic_ += duration;
    wall_ += duration;
}

}  // namespace marmot::test
