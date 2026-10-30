#include "modules/sources/system.h"

#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_approx.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/series.h"
#include "openwrt/file.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

using Catch::Approx;
using std::chrono::seconds;

constexpr uint64_t kKiB = 1024;

/// A stat file whose cpu line has the given busy and idle jiffies (user and idle).
std::string statFile(uint64_t user, uint64_t idle) {
    return "cpu  " + std::to_string(user) + " 0 0 " + std::to_string(idle) +
           " 0 0 0 0 0 0\ncpu0 1 2 3 4 5 6 7 8 9 10\nintr 1\n";
}

constexpr const char* kMeminfo =
    "MemTotal:        1000 kB\nMemFree:          100 kB\nMemAvailable:     250 kB\nBuffers: 5 kB\n";

/// Creates the directory @p path, which may exist.
void makeDir(const std::string& path) {
    if (mkdir(path.c_str(), 0700) != 0) {
        REQUIRE(errno == EEXIST);
    }
}

/// The source with a directory of its own for /proc and /sys, and a clock and timers to drive it.
struct Fixture {
    Fixture() {
        makeDir(dir.file("proc"));
        makeDir(dir.file("sys"));
        dir.write("proc/stat", statFile(100, 900));
        dir.write("proc/meminfo", kMeminfo);
        dir.write("proc/loadavg", "0.52 0.40 0.30 1/100 1234\n");
        sub = core.bus.subscribe<SystemSample>(
            [this](const SystemSample& sample) { samples.push_back(sample); });
    }

    /// Returns the paths of the source, with the filesystems from fs.
    SystemPaths paths() {
        return SystemPaths{
            .proc = dir.file("proc"),
            .sys = dir.file("sys"),
            .flash = "flash",
            .tmp = "tmp",
            .fs_stat = [this](const std::string& path) -> std::expected<FsStats, std::string> {
                if (fs_fails) {
                    return std::unexpected("no");
                }
                return path == "flash" ? flash : tmp;
            }};
    }

    /// Creates the thermal zone @p name with the content @p temp of its `temp` file.
    void zone(const std::string& name, const std::string& temp) const {
        makeDir(dir.file("sys/class"));
        makeDir(dir.file("sys/class/thermal"));
        makeDir(dir.file("sys/class/thermal/" + name));
        dir.write("sys/class/thermal/" + name + "/temp", temp);
    }

    /// Starts the source, which polls once.
    void start() {
        source = std::make_unique<SystemSource>(paths());
        REQUIRE(source->start(context).has_value());
    }

    /// Returns the points of the series @p id over the last hour, as values only.
    std::vector<double> values(const std::string& id) const {
        const Series* series = source->series(id);
        REQUIRE(series != nullptr);
        std::vector<double> out;
        const TimePoint now = clock.monotonicNow();
        for (const SeriesPoint& point :
             series->query(now - std::chrono::hours{1}, now, 360).points) {
            out.push_back(point.value);
        }
        return out;
    }

    uint64_t counter(const std::string& name) const {
        const auto counters = source->status().counters;
        const auto found = counters.find(name);
        return found == counters.end() ? 0 : found->second;
    }

    test::TempDir dir;
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core{clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()};
    Context context{.core = core, .timers = timers, .clock = clock, .config = ModuleConfig{}};
    FsStats flash{.total_bytes = 1000 * kKiB, .free_bytes = 500 * kKiB};
    FsStats tmp{.total_bytes = 200 * kKiB, .free_bytes = 100 * kKiB};
    bool fs_fails = false;
    std::unique_ptr<SystemSource> source;
    std::vector<SystemSample> samples;  ///< What the source published.
    Subscription sub;                   ///< Collects the samples.
};

TEST_CASE("the first poll stores the CPU baseline and reads the rest", "[system]") {
    Fixture f;
    f.start();
    CHECK(f.source->status().state == ModuleState::kRunning);
    CHECK(f.source->status().last_data.has_value());
    CHECK(f.values("cpu").empty());
    REQUIRE(f.values("mem").size() == 1);
    CHECK(f.values("mem")[0] == Approx(75));
    REQUIRE(f.values("load").size() == 1);
    CHECK(f.values("load")[0] == Approx(0.52));
    CHECK(f.counter("polls") == 1);
    CHECK(f.counter("read_errors") == 0);
}

TEST_CASE("every poll publishes what it read, the flash only when it read it", "[system]") {
    Fixture f;
    f.zone("thermal_zone0", "45000\n");
    f.start();
    REQUIRE(f.samples.size() == 1);
    CHECK_FALSE(f.samples[0].cpu_percent.has_value());
    CHECK(f.samples[0].mem_percent.value_or(-1) == Approx(75));
    CHECK(f.samples[0].temperature_c.value_or(-1) == Approx(45));
    const StorageSample flash = f.samples[0].flash.value_or(StorageSample{});
    CHECK(flash.total_bytes == 1000 * kKiB);
    CHECK(flash.free_bytes == 500 * kKiB);

    f.dir.write("proc/stat", statFile(130, 970));
    f.dir.write("proc/meminfo", "garbage");
    f.timers.advance(seconds{10});
    REQUIRE(f.samples.size() == 2);
    CHECK(f.samples[1].cpu_percent.value_or(-1) == Approx(30));
    CHECK_FALSE(f.samples[1].mem_percent.has_value());
    CHECK_FALSE(f.samples[1].flash.has_value());

    f.fs_fails = true;
    f.timers.advance(seconds{50});
    REQUIRE(f.samples.size() == 7);
    CHECK_FALSE(f.samples[6].flash.has_value());
}

TEST_CASE("the CPU load is the busy share of the time since the last poll", "[system]") {
    Fixture f;
    f.start();
    f.dir.write("proc/stat", statFile(130, 970));
    f.timers.advance(seconds{10});
    REQUIRE(f.values("cpu").size() == 1);
    // 30 busy of 100, whatever the per-core lines say.
    CHECK(f.values("cpu")[0] == Approx(30));
    // Time that stands still, or goes back, gives no value.
    f.timers.advance(seconds{10});
    f.dir.write("proc/stat", statFile(10, 10));
    f.timers.advance(seconds{10});
    CHECK(f.values("cpu").size() == 1);
    CHECK(f.counter("read_errors") == 0);
}

TEST_CASE("iowait counts as idle", "[system]") {
    Fixture f;
    f.dir.write("proc/stat", "cpu  10 0 10 80 0 0 0 0\n");
    f.start();
    f.dir.write("proc/stat", "cpu  20 0 20 80 40 0 0 0\n");
    f.timers.advance(seconds{10});
    REQUIRE(f.values("cpu").size() == 1);
    CHECK(f.values("cpu")[0] == Approx(100.0 * 20 / 60));
}

TEST_CASE("iowait that goes back does not give more than a full load", "[system]") {
    Fixture f;
    f.dir.write("proc/stat", "cpu  10 0 10 80 40 0 0 0\n");
    f.start();
    // The busy time grows by 30 while the total grows by 20.
    f.dir.write("proc/stat", "cpu  30 0 20 80 30 0 0 0\n");
    f.timers.advance(seconds{10});
    REQUIRE(f.values("cpu").size() == 1);
    CHECK(f.values("cpu")[0] == Approx(100));
}

TEST_CASE("the temperature is the highest of the thermal zones", "[system]") {
    Fixture f;
    f.start();
    CHECK(f.source->series("temp") == nullptr);
    CHECK(f.source->seriesIds() == std::vector<std::string>{"cpu", "mem", "load"});
    f.zone("thermal_zone0", "45000\n");
    f.zone("thermal_zone1", "51500\n");
    f.zone("cooling_device0", "99000\n");
    f.timers.advance(seconds{10});
    REQUIRE(f.values("temp").size() == 1);
    CHECK(f.values("temp")[0] == Approx(51.5));
    CHECK(f.source->seriesIds() == std::vector<std::string>{"cpu", "mem", "load", "temp"});
    CHECK(f.counter("read_errors") == 0);
}

TEST_CASE("a router without thermal zones has no temperature and no error", "[system]") {
    Fixture f;
    makeDir(f.dir.file("sys/class"));
    makeDir(f.dir.file("sys/class/thermal"));
    makeDir(f.dir.file("sys/class/thermal/cooling_device0"));
    f.start();
    CHECK(f.source->series("temp") == nullptr);
    CHECK(f.counter("read_errors") == 0);
}

TEST_CASE("a zone that cannot be read is counted and the others still count", "[system]") {
    Fixture f;
    f.zone("thermal_zone0", "garbage");
    f.zone("thermal_zone1", "40000");
    f.zone("thermal_zone2", "");
    makeDir(f.dir.file("sys/class/thermal/thermal_zone3"));
    f.start();
    REQUIRE(f.values("temp").size() == 1);
    CHECK(f.values("temp")[0] == Approx(40));
    CHECK(f.counter("read_errors") == 3);
}

TEST_CASE("malformed content is skipped and counted", "[system]") {
    Fixture f;
    f.dir.write("proc/stat", "cpu  1 two 3 4\n");
    f.dir.write("proc/meminfo", "MemTotal: 0 kB\nMemAvailable: 0 kB\n");
    f.dir.write("proc/loadavg", "x y z\n");
    f.start();
    CHECK(f.counter("read_errors") == 3);
    CHECK_FALSE(f.source->status().last_data.has_value());
    CHECK(f.values("mem").empty());
    CHECK(f.values("load").empty());

    f.dir.write("proc/stat", "cpu  1 2\n");
    f.dir.write("proc/meminfo", "MemTotal: 100 MB\nMemAvailable: 5 kB\n");
    f.dir.write("proc/loadavg", "");
    f.timers.advance(seconds{10});
    CHECK(f.counter("read_errors") == 6);

    f.dir.write("proc/stat", "intr 1\n");
    f.dir.write("proc/meminfo", "MemTotal: 100 kB\n");
    f.dir.write("proc/loadavg", "1.0\n");
    f.timers.advance(seconds{10});
    CHECK(f.counter("read_errors") == 8);
    CHECK(f.values("load").size() == 1);
}

TEST_CASE("missing files are counted and do not stop the next poll", "[system]") {
    Fixture f;
    f.start();
    REQUIRE(unlink(f.dir.file("proc/meminfo").c_str()) == 0);
    REQUIRE(unlink(f.dir.file("proc/stat").c_str()) == 0);
    f.timers.advance(seconds{10});
    CHECK(f.counter("read_errors") == 2);
    CHECK(f.counter("polls") == 2);
    f.dir.write("proc/meminfo", kMeminfo);
    f.timers.advance(seconds{10});
    CHECK(f.values("mem").size() == 2);
}

TEST_CASE("the storage is read every sixth poll", "[system]") {
    Fixture f;
    f.start();
    CHECK(f.counter("flash_total_kib") == 1000);
    CHECK(f.counter("flash_free_kib") == 500);
    CHECK(f.counter("tmp_total_kib") == 200);
    CHECK(f.counter("tmp_free_kib") == 100);
    CHECK(f.source->status().message.empty());
    f.flash.free_bytes = 99 * kKiB;
    f.timers.advance(seconds{50});
    CHECK(f.counter("flash_free_kib") == 500);
    f.timers.advance(seconds{10});
    CHECK(f.counter("flash_free_kib") == 99);
    CHECK(f.source->status().message == "flash almost full");
    f.flash.free_bytes = 100 * kKiB;
    f.timers.advance(seconds{60});
    CHECK(f.source->status().message.empty());
    // A flash that cannot be read says nothing, the old warning does not stay.
    f.flash.free_bytes = 99 * kKiB;
    f.timers.advance(seconds{60});
    CHECK(f.source->status().message == "flash almost full");
    f.fs_fails = true;
    f.timers.advance(seconds{60});
    CHECK(f.source->status().message.empty());
}

TEST_CASE("a filesystem that cannot be read is counted", "[system]") {
    Fixture f;
    f.fs_fails = true;
    f.start();
    CHECK(f.counter("read_errors") == 2);
    CHECK(f.counter("flash_total_kib") == 0);
}

TEST_CASE("the real system gives values", "[system]") {
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core{clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()};
    Context context{.core = core, .timers = timers, .clock = clock, .config = ModuleConfig{}};
    SystemSource source;
    REQUIRE(source.start(context).has_value());
    timers.advance(seconds{10});
    CHECK(source.status().counters["flash_total_kib"] > 0);
    const Series* mem = source.series("mem");
    REQUIRE(mem != nullptr);
    CHECK(mem->last().has_value());
}

TEST_CASE("stop ends the polling and start begins again", "[system]") {
    Fixture f;
    f.start();
    f.source->stop();
    CHECK(f.source->status().state == ModuleState::kStopped);
    f.timers.advance(seconds{30});
    CHECK(f.counter("polls") == 1);
    REQUIRE(f.source->start(f.context).has_value());
    CHECK(f.counter("polls") == 2);
    // The baseline is stored again, so there is no load yet.
    f.dir.write("proc/stat", statFile(200, 1000));
    f.timers.advance(seconds{10});
    CHECK(f.values("cpu").size() == 1);
    f.source->reload(ModuleConfig{});
    CHECK(f.source->alertTypes().empty());
    CHECK(f.source->name() == "system");
    CHECK(f.source->series("nope") == nullptr);
}

}  // namespace
}  // namespace marmot
