#include "core/series.h"

#include <chrono>
#include <cstdint>
#include <limits>

#include <catch2/catch_approx.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"

namespace marmot {
namespace {

using Catch::Approx;
using std::chrono::minutes;
using std::chrono::seconds;

/// A time @p s seconds after the start of the steady clock, which is far from the epoch.
TimePoint at(int64_t s) { return TimePoint{} + seconds{100000 + s}; }

TEST_CASE("an empty series has no sample and no points", "[series]") {
    const Series series({{seconds{10}, 6}});
    CHECK_FALSE(series.last().has_value());
    const auto result = series.query(at(0), at(100), 10);
    CHECK(result.points.empty());
    CHECK(result.step == Duration{});
    CHECK(Series({}).query(at(0), at(1), 1).points.empty());
}

TEST_CASE("samples in one bucket are averaged", "[series]") {
    Series series({{seconds{10}, 6}});
    series.add(at(0), 10);
    series.add(at(4), 20);
    series.add(at(10), 5);
    REQUIRE(series.last().has_value());
    const Series::Sample last = series.last().value_or(Series::Sample{});
    CHECK(last.value == 5);
    CHECK(last.time == at(10));
    const auto result = series.query(at(0), at(10), 10);
    REQUIRE(result.points.size() == 2);
    CHECK(result.step == seconds{10});
    CHECK(result.points[0].time == at(0));
    CHECK(result.points[0].value == Approx(15));
    CHECK(result.points[1].time == at(10));
    CHECK(result.points[1].value == Approx(5));
}

TEST_CASE("skipped buckets are missing", "[series]") {
    Series series({{seconds{10}, 6}});
    series.add(at(0), 1);
    series.add(at(40), 2);
    const auto result = series.query(at(0), at(40), 10);
    REQUIRE(result.points.size() == 2);
    CHECK(result.points[0].time == at(0));
    CHECK(result.points[1].time == at(40));
}

TEST_CASE("the ring forgets the oldest buckets", "[series]") {
    Series series({{seconds{10}, 3}});
    for (int64_t i = 0; i < 7; ++i) {
        series.add(at(i * 10), static_cast<double>(i));
    }
    const auto result = series.query(at(0), at(60), 10);
    REQUIRE(result.points.size() == 3);
    CHECK(result.points[0].value == Approx(4));
    CHECK(result.points[2].value == Approx(6));
    // A jump of more than the capacity leaves nothing of the old data.
    series.add(at(500), 9);
    const auto jumped = series.query(at(0), at(500), 10);
    REQUIRE(jumped.points.size() == 1);
    CHECK(jumped.points[0].value == Approx(9));
}

TEST_CASE("old and non-finite samples are ignored", "[series]") {
    Series series({{seconds{10}, 6}});
    series.add(at(50), 1);
    series.add(at(20), 100);
    series.add(at(55), std::numeric_limits<double>::quiet_NaN());
    series.add(at(56), std::numeric_limits<double>::infinity());
    const auto result = series.query(at(0), at(100), 10);
    REQUIRE(result.points.size() == 1);
    CHECK(result.points[0].value == Approx(1));
    CHECK(series.last().value_or(Series::Sample{}).time == at(50));
    // A late sample in the open bucket still counts.
    series.add(at(52), 3);
    CHECK(series.query(at(0), at(100), 10).points[0].value == Approx(2));
}

TEST_CASE("a coarse tier holds the average over its step", "[series]") {
    Series series({{seconds{10}, 6}, {minutes{1}, 10}});
    for (int64_t i = 0; i < 12; ++i) {
        series.add(at(i * 10), i % 2 == 0 ? 10 : 20);
    }
    // 120 s of history does not fit the fine tier (60 s), so the coarse one answers.
    const auto result = series.query(at(0), at(120), 100);
    CHECK(result.step == minutes{1});
    REQUIRE(!result.points.empty());
    for (const auto& point : result.points) {
        CHECK(point.value == Approx(15));
    }
}

TEST_CASE("the finest tier that reaches back is chosen", "[series]") {
    Series series({{seconds{10}, 6}, {minutes{1}, 10}});
    series.add(at(0), 1);
    series.add(at(30), 2);
    CHECK(series.query(at(0), at(30), 10).step == seconds{10});
    series.add(at(300), 3);
    CHECK(series.query(at(250), at(300), 10).step == seconds{10});
    // A period as long as the span of the tier fits it.
    CHECK(series.query(at(240), at(300), 10).step == seconds{10});
    CHECK(series.query(at(230), at(300), 10).step == minutes{1});
    CHECK(series.query(at(0), at(300), 10).step == minutes{1});
    // Beyond the coarsest tier the coarsest one answers anyway, merged to the limit.
    CHECK(series.query(at(-100000), at(300), 10).step % minutes{1} == Duration{});
}

TEST_CASE("a query merges buckets down to the limit", "[series]") {
    Series series({{seconds{10}, 100}});
    for (int64_t i = 0; i < 20; ++i) {
        series.add(at(i * 10), static_cast<double>(i));
    }
    const auto result = series.query(at(0), at(190), 5);
    CHECK(result.step == seconds{40});
    REQUIRE(result.points.size() == 5);
    CHECK(result.points[0].time == at(0));
    CHECK(result.points[0].value == Approx(1.5));
    CHECK(result.points[4].value == Approx(17.5));
    const auto one = series.query(at(0), at(190), 1);
    REQUIRE(one.points.size() == 1);
    // The one run starts at the first multiple of its length, bucket 10013 of the 10000 to 10019.
    CHECK(one.points[0].value == Approx(16));
    CHECK(series.query(at(0), at(190), 0).points.empty());
}

TEST_CASE("the step depends on the range and the runs keep their place", "[series]") {
    Series series({{seconds{10}, 360}});
    for (int64_t i = 0; i < 100; ++i) {
        series.add(at(i * 10), 1);
    }
    const auto first = series.query(at(0), at(990), 10);
    CHECK(first.step == seconds{100});
    series.add(at(1000), 1);
    series.add(at(1010), 1);
    const auto later = series.query(at(10), at(1000), 10);
    CHECK(later.step == first.step);
    // Every run starts at a multiple of the step.
    for (const auto& point : later.points) {
        CHECK(point.time.time_since_epoch().count() % later.step.count() == 0);
    }
}

TEST_CASE("a sample before the clock start is ignored", "[series]") {
    Series series({{seconds{10}, 6}});
    series.add(TimePoint{} - seconds{5}, 1);
    CHECK_FALSE(series.last().has_value());
    series.add(TimePoint{}, 2);
    CHECK(series.last().has_value());
}

TEST_CASE("a merged run averages only the buckets that have data", "[series]") {
    Series gappy({{seconds{10}, 100}});
    gappy.add(at(20), 10);
    gappy.add(at(40), 20);
    const auto merged = gappy.query(at(20), at(50), 1);
    REQUIRE(merged.points.size() == 1);
    CHECK(merged.points[0].value == Approx(15));
}

TEST_CASE("a query limits itself to the range and works near the clock start", "[series]") {
    Series series({{seconds{10}, 6}});
    series.add(TimePoint{} + seconds{5}, 1);
    series.add(TimePoint{} + seconds{15}, 2);
    CHECK(series.query(TimePoint{} - minutes{10}, TimePoint{} + minutes{1}, 100).points.size() ==
          2);
    CHECK(series.query(TimePoint{} + seconds{10}, TimePoint{} + minutes{1}, 10).points.size() == 1);
    CHECK(series.query(TimePoint{} + minutes{1}, TimePoint{} + seconds{10}, 10).points.empty());
    CHECK(series.query(TimePoint{} + minutes{5}, TimePoint{} + minutes{6}, 10).points.empty());
}

}  // namespace
}  // namespace marmot
