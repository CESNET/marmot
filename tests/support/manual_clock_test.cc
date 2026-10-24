#include "tests/support/manual_clock.h"

#include <chrono>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"

namespace marmot::test {
namespace {

using std::chrono::hours;
using std::chrono::milliseconds;
using std::chrono::minutes;
using std::chrono::seconds;
using std::chrono::sys_days;
using std::chrono::year_month_day;

// 2026-10-22 00:00:00 UTC, an arbitrary date after a successful NTP sync.
constexpr Clock::WallTime kSyncedTime =
    sys_days{year_month_day{std::chrono::year{2026}, std::chrono::October, std::chrono::day{22}}};

TEST_CASE("ManualClock starts like a router before the first NTP sync", "[clock]") {
    const ManualClock clock;
    CHECK(clock.wallNow() == Clock::WallTime{});
    CHECK(clock.monotonicNow() > Clock::MonotonicTime{});
    CHECK_FALSE(clock.wallSynced());
}

TEST_CASE("ManualClock starts at the given times", "[clock]") {
    const Clock::MonotonicTime monotonic{hours{5}};
    const ManualClock clock(monotonic, kSyncedTime);
    CHECK(clock.monotonicNow() == monotonic);
    CHECK(clock.wallNow() == kSyncedTime);
    CHECK_FALSE(clock.wallSynced());
}

TEST_CASE("ManualClock::advance moves both time lines", "[clock]") {
    ManualClock clock(Clock::MonotonicTime{hours{1}}, kSyncedTime);
    const Clock::MonotonicTime start = clock.monotonicNow();

    clock.advance(seconds{90});
    clock.advance(milliseconds{500});

    CHECK(clock.monotonicNow() - start == milliseconds{90'500});
    CHECK(clock.wallNow() - kSyncedTime == milliseconds{90'500});
}

TEST_CASE("ManualClock::setWallTime steps only the wall clock", "[clock]") {
    ManualClock clock;
    clock.advance(seconds{30});
    const Clock::MonotonicTime monotonic = clock.monotonicNow();

    SECTION("forwards, like the first NTP sync") {
        clock.setWallTime(kSyncedTime);
        CHECK(clock.wallNow() == kSyncedTime);
    }
    SECTION("backwards, like a corrected clock") {
        clock.setWallTime(kSyncedTime);
        clock.setWallTime(kSyncedTime - hours{24});
        CHECK(clock.wallNow() == kSyncedTime - hours{24});
    }
    CHECK(clock.monotonicNow() == monotonic);
    CHECK(clock.wallSynced());

    const Clock::WallTime wall = clock.wallNow();
    clock.advance(seconds{1});
    CHECK(clock.monotonicNow() == monotonic + seconds{1});
    CHECK(clock.wallNow() == wall + seconds{1});
}

TEST_CASE("Clock converts between monotonic and wall time with the current offset", "[clock]") {
    ManualClock clock(Clock::MonotonicTime{hours{5}}, kSyncedTime);
    const Clock::MonotonicTime now = clock.monotonicNow();
    CHECK(clock.wallOffset() == kSyncedTime.time_since_epoch() - hours{5});
    CHECK(clock.toWall(now) == kSyncedTime);
    CHECK(clock.toWall(now - minutes{10}) == kSyncedTime - minutes{10});
    CHECK(clock.fromWall(kSyncedTime + hours{1}) == now + hours{1});

    // A wall clock step changes the offset, advancing does not.
    clock.advance(seconds{5});
    CHECK(clock.fromWall(clock.wallNow()) == clock.monotonicNow());
    clock.setWallTime(kSyncedTime + hours{24});
    CHECK(clock.wallOffset() == kSyncedTime.time_since_epoch() + hours{24} - hours{5} - seconds{5});
    CHECK(clock.fromWall(clock.wallNow()) == clock.monotonicNow());
}

TEST_CASE("ManualClock is usable through the Clock interface", "[clock]") {
    ManualClock manual;
    const Clock& clock = manual;
    const Clock::MonotonicTime start = clock.monotonicNow();
    manual.advance(hours{2});
    CHECK(clock.monotonicNow() - start == hours{2});
}

}  // namespace
}  // namespace marmot::test
