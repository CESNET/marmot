#include "tests/support/manual_clock.h"

#include <chrono>

#include "core/clock.h"
#include "core/contract.h"

namespace marmot::test {

using std::chrono::hours;

ManualClock::ManualClock() : ManualClock(MonotonicTime{hours{1}}, WallTime{}) {}

ManualClock::ManualClock(MonotonicTime monotonic, WallTime wall)
    : monotonic_(monotonic), wall_(wall) {}

void ManualClock::advance(Duration duration) {
    if (duration < Duration::zero()) {
        contractViolation("ManualClock::advance(): negative duration");
    }
    monotonic_ += duration;
    wall_ += duration;
}

}  // namespace marmot::test
