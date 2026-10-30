#include "daemon/time_sync.h"

#include <fcntl.h>
#include <sys/stat.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <ios>
#include <iterator>
#include <memory>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "daemon/persistence.h"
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

/// Returns the content of the file at @p path.
std::string slurp(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), {}};
}

/// Returns the text of `inventory.jsonl` that was saved at @p saved and holds a device last seen
/// at @p seen, both in epoch seconds.
std::string inventoryFile(int64_t saved, int64_t seen) {
    return R"({"type":"header","version":1,"saved":)" + std::to_string(saved) +
           "}\n"
           R"({"type":"device","mac":"02:00:00:00:00:01","last_seen":)" +
           std::to_string(seen) + "}\n";
}

/// Returns the configuration of a persistence that keeps its files in @p dir.
PersistenceConfig config(const test::TempDir& dir) {
    PersistenceConfig result;
    result.dir = dir.path();
    return result;
}

/// Returns @p time as epoch seconds of the wall clock.
int64_t epochOf(const Clock& clock, TimePoint time) {
    return std::chrono::duration_cast<seconds>(clock.toWall(time).time_since_epoch()).count();
}

/// A process with a state directory in @p dir. start() loads the state, as the daemon does
/// before the time sync looks at it.
struct Fixture {
    explicit Fixture(const test::TempDir& dir, int64_t wall = kWallStart)
        : Fixture(dir, wall, config(dir), PersistenceSeams{}) {}

    /// Starts at @p wall with the persistence settings @p settings and @p seams.
    Fixture(const test::TempDir& dir, int64_t wall, const PersistenceConfig& settings,
            const PersistenceSeams& seams)
        : clock(TimePoint{hours{10}}, Clock::WallTime{seconds{wall}}),
          core(
              clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()),
          persistence(core, clock, timers, settings, seams),
          sync(core, clock, SyncMarker(dir.file("time-synced")), persistence) {}

    /// Starts the time sync and loads the state, in the order of the daemon.
    void start() {
        sync.start();
        persistence.start([] {});
    }

    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core;
    Persistence persistence;
    TimeSync sync;
};

TEST_CASE("a sync before the start makes the time usable at once", "[time_sync]") {
    const test::TempDir dir;
    Fixture f(dir);
    dir.write("time-synced", "");
    f.start();
    CHECK(f.core.wallTimeUsable());
    CHECK(f.sync.state() == TimeState::kSynced);
    CHECK_FALSE(f.sync.warning().has_value());
}

TEST_CASE("without a sync the time is waited for, and the status warns", "[time_sync]") {
    const test::TempDir dir;
    Fixture f(dir);
    f.start();
    f.timers.advance(minutes{59});
    CHECK_FALSE(f.core.wallTimeUsable());
    CHECK(f.sync.state() == TimeState::kWaiting);
    CHECK(f.sync.warning().has_value());
}

TEST_CASE("after an hour without a sync the time counts if no state is newer", "[time_sync]") {
    const test::TempDir dir;
    Fixture f(dir);
    f.start();
    f.timers.advance(hours{1});
    CHECK(f.core.wallTimeUsable());
    CHECK(f.sync.state() == TimeState::kFallback);
    CHECK(f.sync.warning() == "time not synced, timestamps use the system clock");
}

TEST_CASE("a state saved before the time lets the fallback through", "[time_sync]") {
    const test::TempDir dir;
    dir.write("inventory.jsonl", inventoryFile(kWallStart - 1000, kWallStart - 1300));
    Fixture f(dir);
    f.start();
    f.timers.advance(hours{1});
    CHECK(f.sync.state() == TimeState::kFallback);
}

TEST_CASE("a state saved after the time keeps it unusable until the clock passes the save",
          "[time_sync]") {
    const test::TempDir dir;
    const int64_t saved = kWallStart + 9000;
    dir.write("alerts.jsonl",
              R"({"type":"header","version":1,"saved":)" + std::to_string(saved) + "}\n");
    // The file was copied, so its modification time says nothing about what it holds.
    setMtime(dir.file("alerts.jsonl"), kWallStart - 5000);
    Fixture f(dir);
    f.start();
    f.timers.advance(hours{1});
    CHECK_FALSE(f.core.wallTimeUsable());
    CHECK(f.sync.state() == TimeState::kUnusable);
    CHECK(f.sync.warning().has_value());

    // The clock is later than the modification time and earlier than the save.
    f.timers.advance(hours{1});
    CHECK(f.sync.state() == TimeState::kUnusable);

    f.timers.advance(hours{1});
    CHECK(f.core.wallTimeUsable());
    CHECK(f.sync.state() == TimeState::kFallback);
}

TEST_CASE("the check waits for a storage that is not loaded yet", "[time_sync]") {
    const test::TempDir dir;
    dir.write("inventory.jsonl", inventoryFile(kWallStart + 9000, kWallStart));
    // The storage is a mount point that shows up after the hour, and the wait lasts longer.
    dir.write("mounts", "");
    PersistenceConfig settings = config(dir);
    settings.fstab_targets = {dir.path()};
    settings.mount_wait = hours{2};
    Fixture f(dir, kWallStart, settings, PersistenceSeams{.mounts_path = dir.file("mounts")});
    f.start();
    f.timers.advance(hours{1});
    CHECK_FALSE(f.core.wallTimeUsable());
    CHECK(f.sync.state() == TimeState::kWaiting);

    // The load finds a save that is later than the clock.
    dir.write("mounts", "disk " + dir.path() + " ext4 rw 0 0\n");
    f.timers.advance(minutes{2});
    CHECK_FALSE(f.core.wallTimeUsable());
    CHECK(f.sync.state() == TimeState::kUnusable);
}

TEST_CASE("a save and a restart after the fallback keep the times as they were", "[time_sync]") {
    const test::TempDir dir;
    const int64_t saved = kWallStart + 9000;
    const std::string seen = R"("last_seen":)" + std::to_string(saved - 300) + ",";
    dir.write("inventory.jsonl", inventoryFile(saved, saved - 300));
    {
        Fixture f(dir);
        f.start();
        f.timers.advance(hours{3});
        REQUIRE(f.sync.state() == TimeState::kFallback);
        f.persistence.flush();
        CHECK(slurp(dir.file("inventory.jsonl")).find(seen) != std::string::npos);
    }
    Fixture next(dir, kWallStart + 20000);
    next.start();
    next.timers.advance(hours{1});
    REQUIRE(next.sync.state() == TimeState::kFallback);
    next.persistence.flush();
    CHECK(slurp(dir.file("inventory.jsonl")).find(seen) != std::string::npos);
}

TEST_CASE("a sync that arrives while waiting is found by the next housekeeping", "[time_sync]") {
    const test::TempDir dir;
    Fixture f(dir);
    f.start();
    f.timers.advance(minutes{30});
    dir.write("time-synced", "");
    CHECK(f.sync.state() == TimeState::kWaiting);
    CHECK_FALSE(f.core.wallTimeUsable());
    f.timers.advance(minutes{1});
    CHECK(f.sync.state() == TimeState::kSynced);
    CHECK(f.core.wallTimeUsable());
    CHECK_FALSE(f.sync.warning().has_value());
    f.timers.advance(hours{2});
    CHECK(f.sync.state() == TimeState::kSynced);
}

TEST_CASE("a destroyed time sync is no longer called by the housekeeping", "[time_sync]") {
    const test::TempDir dir;
    Fixture f(dir);
    auto other = std::make_unique<TimeSync>(f.core, f.clock, SyncMarker(dir.file("time-synced")),
                                            f.persistence);
    other->start();
    other.reset();
    dir.write("time-synced", "");
    f.timers.advance(minutes{1});
    CHECK_FALSE(f.core.wallTimeUsable());
}

TEST_CASE("a sync after the clock was found unusable ends the warning", "[time_sync]") {
    const test::TempDir dir;
    dir.write("inventory.jsonl", inventoryFile(kWallStart + 9000, kWallStart));
    Fixture f(dir);
    f.start();
    f.timers.advance(hours{1});
    REQUIRE(f.sync.state() == TimeState::kUnusable);
    dir.write("time-synced", "");
    f.timers.advance(minutes{1});
    CHECK(f.sync.state() == TimeState::kSynced);
    CHECK(f.core.wallTimeUsable());
}

TEST_CASE("a correction comes before the ageing of the same housekeeping", "[time_sync]") {
    const test::TempDir dir;
    // Seen 30 days minus an hour ago, so the fallback hour makes it exactly 30 days old.
    const seconds age = hours{30 * 24} - hours{1};
    dir.write("inventory.jsonl", inventoryFile(kWallStart - 1, kWallStart - age.count()));
    Fixture f(dir);
    const MacAddr mac{.bytes = {0x02, 0, 0, 0, 0, 1}};
    f.start();
    f.timers.advance(hours{1});
    REQUIRE(f.sync.state() == TimeState::kFallback);
    REQUIRE(f.core.inventory.device(mac) != nullptr);

    // The sync moves the clock back an hour, so the device is younger than it seemed.
    f.clock.setWallTime(f.clock.wallNow() - hours{1});
    dir.write("time-synced", "");
    f.timers.advance(minutes{1});
    CHECK(f.sync.state() == TimeState::kSynced);
    CHECK(f.core.inventory.device(mac) != nullptr);
}

TEST_CASE("a sync before the start keeps the times of the loaded state", "[time_sync]") {
    const test::TempDir dir;
    dir.write("inventory.jsonl", inventoryFile(kWallStart - 60, kWallStart - 300));
    Fixture f(dir);
    dir.write("time-synced", "");
    f.start();
    CHECK(f.core.wallTimeUsable());
    CHECK(f.sync.state() == TimeState::kSynced);
    const Device* device = f.core.inventory.device(MacAddr{.bytes = {0x02, 0, 0, 0, 0, 1}});
    REQUIRE(device != nullptr);
    CHECK(epochOf(f.clock, device->last_seen) == kWallStart - 300);
}

TEST_CASE("a sync during the mount wait is seen before the load", "[time_sync]") {
    const test::TempDir dir;
    dir.write("inventory.jsonl", inventoryFile(kWallStart - 60, kWallStart - 300));
    dir.write("mounts", "");
    PersistenceConfig settings = config(dir);
    settings.fstab_targets = {dir.path()};
    settings.mount_wait = hours{2};
    Fixture f(dir, kWallStart, settings, PersistenceSeams{.mounts_path = dir.file("mounts")});
    f.start();
    dir.write("time-synced", "");
    f.timers.advance(minutes{2});
    CHECK(f.core.wallTimeUsable());
    CHECK(f.sync.state() == TimeState::kSynced);

    dir.write("mounts", "disk " + dir.path() + " ext4 rw 0 0\n");
    f.timers.advance(minutes{2});
    const Device* device = f.core.inventory.device(MacAddr{.bytes = {0x02, 0, 0, 0, 0, 1}});
    REQUIRE(device != nullptr);
    CHECK(epochOf(f.clock, device->last_seen) == kWallStart - 300);
}

TEST_CASE("a sync after the fallback corrects the times again", "[time_sync]") {
    const test::TempDir dir;
    Fixture f(dir);
    Device old_device(MacAddr{.bytes = {0x02, 0, 0, 0, 0, 1}});
    const TimePoint loaded = f.clock.monotonicNow() - hours{2};
    old_device.last_seen = loaded;
    REQUIRE(f.core.inventory.restoreDevice(old_device));
    f.start();
    f.timers.advance(hours{1});
    REQUIRE(f.sync.state() == TimeState::kFallback);
    const MacAddr mac = old_device.mac;
    CHECK(f.core.inventory.device(mac)->last_seen == loaded);

    const Duration offset_before = f.clock.wallOffset();
    f.clock.setWallTime(f.clock.wallNow() + seconds{5000});
    const Duration step = f.clock.wallOffset() - offset_before;
    dir.write("time-synced", "");
    f.timers.advance(minutes{1});
    CHECK(f.sync.state() == TimeState::kSynced);
    CHECK(f.core.inventory.device(mac)->last_seen == loaded - step);
    f.timers.advance(hours{1});
    CHECK(f.core.inventory.device(mac)->last_seen == loaded - step);
}

}  // namespace
}  // namespace marmot
