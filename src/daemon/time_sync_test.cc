#include "daemon/time_sync.h"

#include <fcntl.h>
#include <sys/stat.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

using std::chrono::hours;
using std::chrono::minutes;
using std::chrono::seconds;

constexpr int64_t kWallStart = 1'800'000'000;  ///< Epoch seconds of the test clock.

/// Sets the modification time of @p path to @p epoch_seconds.
void setMtime(const std::string& path, int64_t epoch_seconds) {
    const timespec stamp{.tv_sec = epoch_seconds, .tv_nsec = 0};
    const std::array<timespec, 2> times = {stamp, stamp};
    REQUIRE(utimensat(AT_FDCWD, path.c_str(), times.data(), 0) == 0);
}

struct Fixture {
    Fixture()
        : clock(TimePoint{hours{10}}, Clock::WallTime{seconds{kWallStart}}),
          core(
              clock, timers, Limits{.max_devices = 10}, [](const Alert&) {}, test::countingIds()),
          fallback(core, timers, clock, SyncMarker(dir.file("time-synced")), dir.file("state")) {
        mkdir(dir.file("state").c_str(), 0755);
    }

    test::TempDir dir;
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core;
    WallTimeFallback fallback;
};

TEST_CASE("a sync before the start makes the time usable at once", "[time_sync]") {
    Fixture f;
    f.dir.write("time-synced", "");
    f.fallback.start();
    CHECK(f.core.wallTimeUsable());
    CHECK(f.fallback.state() == TimeState::kSynced);
    CHECK_FALSE(f.fallback.warning().has_value());
}

TEST_CASE("without a sync the time is waited for, and the status warns", "[time_sync]") {
    Fixture f;
    f.fallback.start();
    f.timers.advance(minutes{59});
    CHECK_FALSE(f.core.wallTimeUsable());
    CHECK(f.fallback.state() == TimeState::kWaiting);
    CHECK(f.fallback.warning().has_value());
}

TEST_CASE("after an hour without a sync the time counts if no state is newer", "[time_sync]") {
    Fixture f;
    f.fallback.start();
    f.timers.advance(hours{1});
    CHECK(f.core.wallTimeUsable());
    CHECK(f.fallback.state() == TimeState::kFallback);
    CHECK(f.fallback.warning() == "time not synced, timestamps use the system clock");
}

TEST_CASE("a state file that is older than the time lets the fallback through", "[time_sync]") {
    Fixture f;
    f.dir.write("state/inventory.jsonl", "x");
    setMtime(f.dir.file("state/inventory.jsonl"), kWallStart - 1000);
    f.fallback.start();
    f.timers.advance(hours{1});
    CHECK(f.fallback.state() == TimeState::kFallback);
}

TEST_CASE("a state file from the future keeps the time unusable and the check repeats",
          "[time_sync]") {
    Fixture f;
    f.dir.write("state/alerts.jsonl.bak", "x");
    setMtime(f.dir.file("state/alerts.jsonl.bak"), kWallStart + 100000);
    f.fallback.start();
    f.timers.advance(hours{1});
    CHECK_FALSE(f.core.wallTimeUsable());
    CHECK(f.fallback.state() == TimeState::kUnusable);
    CHECK(f.fallback.warning().has_value());

    f.timers.advance(hours{1});
    CHECK(f.fallback.state() == TimeState::kUnusable);

    // The clock was set meanwhile, to a time that is later than the file.
    setMtime(f.dir.file("state/alerts.jsonl.bak"), kWallStart - 10);
    f.timers.advance(hours{1});
    CHECK(f.core.wallTimeUsable());
    CHECK(f.fallback.state() == TimeState::kFallback);
}

TEST_CASE("a sync that arrives while waiting ends the waiting", "[time_sync]") {
    Fixture f;
    f.fallback.start();
    f.timers.advance(minutes{30});
    f.dir.write("time-synced", "");
    CHECK(f.fallback.state() == TimeState::kSynced);
    f.timers.advance(hours{1});
    // The Core does the correction when its housekeeping sees the sync, the fallback adds none.
    CHECK(f.fallback.state() == TimeState::kSynced);
}

}  // namespace
}  // namespace marmot
