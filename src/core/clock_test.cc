#include "core/clock.h"

#include <chrono>
#include <thread>

#include <catch2/catch_test_macros.hpp>

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::minutes;

TEST_CASE("SystemClock monotonic time advances", "[clock]") {
    const SystemClock clock;
    const Clock::MonotonicTime start = clock.monotonicNow();
    std::this_thread::sleep_for(milliseconds{2});
    const Clock::MonotonicTime later = clock.monotonicNow();
    CHECK(later - start >= milliseconds{2});
}

TEST_CASE("SystemClock wall time follows the system clock", "[clock]") {
    const SystemClock clock;
    const auto before = std::chrono::system_clock::now();
    const Clock::WallTime now = clock.wallNow();
    const auto after = std::chrono::system_clock::now();
    // NTP may step the clock between the calls.
    CHECK(now >= before - minutes{1});
    CHECK(now <= after + minutes{1});
}

TEST_CASE("SystemClock is not synced without a sync source", "[clock]") {
    const SystemClock clock;
    CHECK_FALSE(clock.wallSynced());
}

TEST_CASE("SystemClock reports the sync of the predicate it was given", "[clock]") {
    bool synced = false;
    const SystemClock clock([&] { return synced; });
    CHECK_FALSE(clock.wallSynced());
    synced = true;
    CHECK(clock.wallSynced());
}

}  // namespace
}  // namespace marmot
