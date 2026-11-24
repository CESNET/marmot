#include "modules/analyzers/sustained.h"

#include <chrono>
#include <optional>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"
#include "tests/support/manual_clock.h"

namespace marmot {
namespace {

using std::chrono::hours;
using std::chrono::minutes;
using std::chrono::seconds;
using test::ManualClock;

TEST_CASE("the first level settles after the hold time", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{15}, hours{1});
    CHECK_FALSE(sustained.update(true, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(minutes{14});
    CHECK_FALSE(sustained.update(true, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(minutes{1});
    CHECK(sustained.update(true, std::nullopt, clock.monotonicNow()) == true);
    CHECK_FALSE(sustained.update(true, std::nullopt, clock.monotonicNow()).has_value());
}

TEST_CASE("samples a little short of the hold apart settle it", "[sustained]") {
    // A source that samples once a minute delivers two samples a few milliseconds short of a
    // minute apart, which settle a hold of one minute.
    ManualClock clock;
    Sustained sustained(minutes{1}, minutes{3});
    CHECK_FALSE(sustained.update(true, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(std::chrono::milliseconds{59'990});
    CHECK(sustained.update(true, std::nullopt, clock.monotonicNow()) == true);

    // A level that lasted the hold less more than the margin does not settle.
    CHECK_FALSE(sustained.update(false, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(seconds{58});
    CHECK_FALSE(sustained.update(false, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(seconds{1});
    CHECK(sustained.update(false, std::nullopt, clock.monotonicNow()) == false);
}

TEST_CASE("a flip before the first level starts the count again", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{10}, hours{1});
    sustained.update(false, std::nullopt, clock.monotonicNow());
    clock.advance(minutes{9});
    CHECK_FALSE(sustained.update(true, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(minutes{9});
    CHECK_FALSE(sustained.update(true, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(minutes{1});
    CHECK(sustained.update(true, std::nullopt, clock.monotonicNow()) == true);
}

TEST_CASE("the first level can be inactive", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{5}, hours{1});
    CHECK_FALSE(sustained.update(false, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(minutes{5});
    CHECK(sustained.update(false, std::nullopt, clock.monotonicNow()) == false);
}

TEST_CASE("a change settles only when it lasts, in both directions", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{10}, hours{1});
    sustained.update(true, std::nullopt, clock.monotonicNow());
    clock.advance(minutes{10});
    REQUIRE(sustained.update(true, std::nullopt, clock.monotonicNow()) == true);

    // A dip that ends inside the hold changes nothing and restarts the count.
    clock.advance(minutes{1});
    CHECK_FALSE(sustained.update(false, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(minutes{9});
    CHECK_FALSE(sustained.update(true, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(minutes{1});
    CHECK_FALSE(sustained.update(false, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(minutes{9});
    CHECK_FALSE(sustained.update(false, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(minutes{1});
    CHECK(sustained.update(false, std::nullopt, clock.monotonicNow()) == false);
}

TEST_CASE("a zero hold settles at once and setHold applies to a pending change", "[sustained]") {
    ManualClock clock;
    Sustained instant(Duration::zero(), hours{1});
    CHECK(instant.update(true, std::nullopt, clock.monotonicNow()) == true);
    CHECK(instant.update(false, std::nullopt, clock.monotonicNow()) == false);

    Sustained sustained(minutes{30}, hours{1});
    sustained.update(true, std::nullopt, clock.monotonicNow());
    clock.advance(minutes{5});
    sustained.setHold(minutes{5});
    CHECK(sustained.update(true, std::nullopt, clock.monotonicNow()) == true);
}

TEST_CASE("the settled level is exposed", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{5}, hours{1});
    CHECK_FALSE(sustained.level().has_value());
    sustained.update(true, std::nullopt, clock.monotonicNow());
    clock.advance(minutes{5});
    sustained.update(true, std::nullopt, clock.monotonicNow());
    CHECK(sustained.level() == true);
}

TEST_CASE("a gap between levels starts the pending change again", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{2}, seconds{30});
    sustained.update(true, std::nullopt, clock.monotonicNow());
    clock.advance(seconds{30});
    sustained.update(true, std::nullopt, clock.monotonicNow());
    // The source failed for a while, so the minute before it does not count.
    clock.advance(seconds{31});
    CHECK_FALSE(sustained.update(true, std::nullopt, clock.monotonicNow()).has_value());
    for (int i = 0; i < 3; ++i) {
        clock.advance(seconds{30});
        CHECK_FALSE(sustained.update(true, std::nullopt, clock.monotonicNow()).has_value());
    }
    clock.advance(seconds{30});
    CHECK(sustained.update(true, std::nullopt, clock.monotonicNow()) == true);
}

TEST_CASE("a gap keeps the settled level and delays its change", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{1}, seconds{30});
    sustained.update(true, std::nullopt, clock.monotonicNow());
    clock.advance(seconds{30});
    sustained.update(true, std::nullopt, clock.monotonicNow());
    clock.advance(seconds{30});
    REQUIRE(sustained.update(true, std::nullopt, clock.monotonicNow()) == true);

    sustained.update(false, std::nullopt, clock.monotonicNow());
    clock.advance(seconds{30});
    sustained.update(false, std::nullopt, clock.monotonicNow());
    clock.advance(minutes{5});
    // The levels before the gap do not count, and the level is still the settled one.
    CHECK_FALSE(sustained.update(false, std::nullopt, clock.monotonicNow()).has_value());
    CHECK(sustained.level() == true);
    clock.advance(seconds{30});
    CHECK_FALSE(sustained.update(false, std::nullopt, clock.monotonicNow()).has_value());
    clock.advance(seconds{30});
    CHECK(sustained.update(false, std::nullopt, clock.monotonicNow()) == false);
}

/// Feeds @p sustained the value @p value as a qualifying sample at the time of @p clock.
std::optional<bool> hit(Sustained& sustained, const ManualClock& clock, double value) {
    return sustained.update(true, value, clock.monotonicNow());
}

/// Feeds @p sustained a sample that does not qualify, which has the value @p value.
std::optional<bool> miss(Sustained& sustained, const ManualClock& clock, double value) {
    return sustained.update(false, value, clock.monotonicNow());
}

/// Returns whether @p sustained has the range from @p min to @p max.
bool rangeIs(const Sustained& sustained, double min, double max) {
    const std::optional<Sustained::Range>& range = sustained.range();
    return range && range->min == min && range->max == max;
}

TEST_CASE("the range of a run is known when the level settles", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{2}, seconds{30});
    CHECK_FALSE(sustained.range().has_value());
    hit(sustained, clock, 96);
    clock.advance(seconds{30});
    hit(sustained, clock, 99);
    clock.advance(seconds{30});
    hit(sustained, clock, 97);
    clock.advance(seconds{30});
    CHECK_FALSE(hit(sustained, clock, 98).has_value());
    clock.advance(seconds{30});
    REQUIRE(hit(sustained, clock, 100) == true);
    REQUIRE(sustained.range().has_value());
    CHECK(rangeIs(sustained, 96, 100));
    CHECK(sustained.settledHold() == minutes{2});
}

TEST_CASE("a sample that does not qualify or a gap starts the range again", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{1}, seconds{30});
    hit(sustained, clock, 50);
    clock.advance(seconds{30});
    // The value of a sample that does not qualify is ignored and the run ends.
    miss(sustained, clock, 10);
    clock.advance(seconds{30});
    hit(sustained, clock, 96);
    clock.advance(seconds{31});
    // A gap ends the run too.
    hit(sustained, clock, 97);
    clock.advance(seconds{30});
    hit(sustained, clock, 98);
    clock.advance(seconds{30});
    REQUIRE(hit(sustained, clock, 99) == true);
    CHECK(rangeIs(sustained, 97, 99));
}

TEST_CASE("the run goes on through a pending recovery", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{1}, seconds{30});
    hit(sustained, clock, 96);
    clock.advance(seconds{30});
    hit(sustained, clock, 97);
    clock.advance(seconds{30});
    REQUIRE(hit(sustained, clock, 98) == true);

    clock.advance(seconds{30});
    miss(sustained, clock, 10);
    clock.advance(seconds{30});
    hit(sustained, clock, 99);
    clock.advance(seconds{30});
    miss(sustained, clock, 10);
    clock.advance(seconds{30});
    hit(sustained, clock, 95);
    CHECK(sustained.level() == true);
    CHECK(rangeIs(sustained, 95, 99));
}

TEST_CASE("the range and the settled hold go when the level settles false and on reset",
          "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{1}, seconds{30});
    hit(sustained, clock, 96);
    clock.advance(seconds{30});
    hit(sustained, clock, 96);
    clock.advance(seconds{30});
    REQUIRE(hit(sustained, clock, 97) == true);
    REQUIRE(sustained.range().has_value());

    miss(sustained, clock, 10);
    clock.advance(seconds{30});
    miss(sustained, clock, 10);
    clock.advance(seconds{30});
    REQUIRE(miss(sustained, clock, 10) == false);
    CHECK_FALSE(sustained.range().has_value());

    hit(sustained, clock, 96);
    clock.advance(seconds{30});
    hit(sustained, clock, 96);
    clock.advance(seconds{30});
    REQUIRE(hit(sustained, clock, 97) == true);
    REQUIRE(sustained.range().has_value());
    sustained.reset();
    CHECK_FALSE(sustained.range().has_value());
    CHECK_FALSE(sustained.level().has_value());
    // The hold survives the reset, a new run needs its full hold.
    hit(sustained, clock, 96);
    clock.advance(seconds{30});
    CHECK_FALSE(hit(sustained, clock, 96).has_value());
}

TEST_CASE("the settled hold stays when the hold changes and is replaced at the next settling",
          "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{1}, seconds{30});
    hit(sustained, clock, 96);
    clock.advance(seconds{30});
    hit(sustained, clock, 96);
    clock.advance(seconds{30});
    REQUIRE(hit(sustained, clock, 97) == true);
    sustained.setHold(minutes{2});
    CHECK(sustained.settledHold() == minutes{1});

    for (int i = 0; i < 4; ++i) {
        miss(sustained, clock, 10);
        clock.advance(seconds{30});
    }
    REQUIRE(miss(sustained, clock, 10) == false);
    for (int i = 0; i < 4; ++i) {
        hit(sustained, clock, 96);
        clock.advance(seconds{30});
    }
    REQUIRE(hit(sustained, clock, 97) == true);
    CHECK(sustained.settledHold() == minutes{2});
}

TEST_CASE("a qualifying sample without a value counts but leaves the range alone", "[sustained]") {
    ManualClock clock;
    Sustained empty(minutes{1}, seconds{30});
    empty.update(true, std::nullopt, clock.monotonicNow());
    clock.advance(seconds{30});
    empty.update(true, std::nullopt, clock.monotonicNow());
    clock.advance(seconds{30});
    REQUIRE(empty.update(true, std::nullopt, clock.monotonicNow()) == true);
    CHECK_FALSE(empty.range().has_value());

    Sustained mixed(minutes{1}, seconds{30});
    mixed.update(true, std::nullopt, clock.monotonicNow());
    clock.advance(seconds{30});
    hit(mixed, clock, 5);
    clock.advance(seconds{30});
    REQUIRE(mixed.update(true, std::nullopt, clock.monotonicNow()) == true);
    CHECK(rangeIs(mixed, 5, 5));
}

TEST_CASE("a level that settles a margin early has its range and hold", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{1}, minutes{3});
    hit(sustained, clock, 96);
    clock.advance(std::chrono::milliseconds{59'990});
    REQUIRE(hit(sustained, clock, 99) == true);
    CHECK(rangeIs(sustained, 96, 99));
    CHECK(sustained.settledHold() == minutes{1});
}

}  // namespace
}  // namespace marmot
