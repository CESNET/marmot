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
    CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
    clock.advance(minutes{14});
    CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
    clock.advance(minutes{1});
    CHECK(sustained.update(true, clock.monotonicNow()) == true);
    CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
}

TEST_CASE("samples a little short of the hold apart settle it", "[sustained]") {
    // A source that samples once a minute delivers two samples a few milliseconds short of a
    // minute apart, which settle a hold of one minute.
    ManualClock clock;
    Sustained sustained(minutes{1}, minutes{3});
    CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
    clock.advance(std::chrono::milliseconds{59'990});
    CHECK(sustained.update(true, clock.monotonicNow()) == true);

    // A level that lasted the hold less more than the margin does not settle.
    CHECK_FALSE(sustained.update(false, clock.monotonicNow()).has_value());
    clock.advance(seconds{58});
    CHECK_FALSE(sustained.update(false, clock.monotonicNow()).has_value());
    clock.advance(seconds{1});
    CHECK(sustained.update(false, clock.monotonicNow()) == false);
}

TEST_CASE("a flip before the first level starts the count again", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{10}, hours{1});
    sustained.update(false, clock.monotonicNow());
    clock.advance(minutes{9});
    CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
    clock.advance(minutes{9});
    CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
    clock.advance(minutes{1});
    CHECK(sustained.update(true, clock.monotonicNow()) == true);
}

TEST_CASE("the first level can be inactive", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{5}, hours{1});
    CHECK_FALSE(sustained.update(false, clock.monotonicNow()).has_value());
    clock.advance(minutes{5});
    CHECK(sustained.update(false, clock.monotonicNow()) == false);
}

TEST_CASE("a change settles only when it lasts, in both directions", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{10}, hours{1});
    sustained.update(true, clock.monotonicNow());
    clock.advance(minutes{10});
    REQUIRE(sustained.update(true, clock.monotonicNow()) == true);

    // A dip that ends inside the hold changes nothing and restarts the count.
    clock.advance(minutes{1});
    CHECK_FALSE(sustained.update(false, clock.monotonicNow()).has_value());
    clock.advance(minutes{9});
    CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
    clock.advance(minutes{1});
    CHECK_FALSE(sustained.update(false, clock.monotonicNow()).has_value());
    clock.advance(minutes{9});
    CHECK_FALSE(sustained.update(false, clock.monotonicNow()).has_value());
    clock.advance(minutes{1});
    CHECK(sustained.update(false, clock.monotonicNow()) == false);
}

TEST_CASE("a zero hold settles at once and setHold applies to a pending change", "[sustained]") {
    ManualClock clock;
    Sustained instant(Duration::zero(), hours{1});
    CHECK(instant.update(true, clock.monotonicNow()) == true);
    CHECK(instant.update(false, clock.monotonicNow()) == false);

    Sustained sustained(minutes{30}, hours{1});
    sustained.update(true, clock.monotonicNow());
    clock.advance(minutes{5});
    sustained.setHold(minutes{5});
    CHECK(sustained.update(true, clock.monotonicNow()) == true);
}

TEST_CASE("the settled level is exposed", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{5}, hours{1});
    CHECK_FALSE(sustained.level().has_value());
    sustained.update(true, clock.monotonicNow());
    clock.advance(minutes{5});
    sustained.update(true, clock.monotonicNow());
    CHECK(sustained.level() == true);
}

TEST_CASE("a gap between levels starts the pending change again", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{2}, seconds{30});
    sustained.update(true, clock.monotonicNow());
    clock.advance(seconds{30});
    sustained.update(true, clock.monotonicNow());
    // The source failed for a while, so the minute before it does not count.
    clock.advance(seconds{31});
    CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
    for (int i = 0; i < 3; ++i) {
        clock.advance(seconds{30});
        CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
    }
    clock.advance(seconds{30});
    CHECK(sustained.update(true, clock.monotonicNow()) == true);
}

TEST_CASE("a gap keeps the settled level and delays its change", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{1}, seconds{30});
    sustained.update(true, clock.monotonicNow());
    clock.advance(seconds{30});
    sustained.update(true, clock.monotonicNow());
    clock.advance(seconds{30});
    REQUIRE(sustained.update(true, clock.monotonicNow()) == true);

    sustained.update(false, clock.monotonicNow());
    clock.advance(seconds{30});
    sustained.update(false, clock.monotonicNow());
    clock.advance(minutes{5});
    // The levels before the gap do not count, and the level is still the settled one.
    CHECK_FALSE(sustained.update(false, clock.monotonicNow()).has_value());
    CHECK(sustained.level() == true);
    clock.advance(seconds{30});
    CHECK_FALSE(sustained.update(false, clock.monotonicNow()).has_value());
    clock.advance(seconds{30});
    CHECK(sustained.update(false, clock.monotonicNow()) == false);
}

TEST_CASE("a settled true level has the last qualifying reading", "[sustained]") {
    ManualClock clock;
    SustainedReading<int> sustained(minutes{2}, hours{1});
    CHECK_FALSE(sustained.reading().has_value());
    sustained.update(7, clock.monotonicNow());
    clock.advance(minutes{1});
    sustained.update(8, clock.monotonicNow());
    clock.advance(minutes{1});
    // The sample that settles the level is the reading, not an earlier one.
    CHECK(sustained.update(9, clock.monotonicNow()) == true);
    CHECK(sustained.level() == true);
    CHECK(sustained.reading() == 9);
    // A sample that does not qualify keeps the reading while the level is true.
    clock.advance(minutes{1});
    CHECK_FALSE(sustained.update(std::nullopt, clock.monotonicNow()).has_value());
    CHECK(sustained.reading() == 9);
}

TEST_CASE("the reading is cleared when the level settles false", "[sustained]") {
    ManualClock clock;
    SustainedReading<int> sustained(minutes{1}, hours{1});
    sustained.update(5, clock.monotonicNow());
    clock.advance(minutes{1});
    REQUIRE(sustained.update(5, clock.monotonicNow()) == true);
    clock.advance(minutes{1});
    sustained.update(std::nullopt, clock.monotonicNow());
    clock.advance(minutes{1});
    CHECK(sustained.update(std::nullopt, clock.monotonicNow()) == false);
    CHECK_FALSE(sustained.reading().has_value());
}

TEST_CASE("a recovery that restarts keeps the reading and takes a new one", "[sustained]") {
    ManualClock clock;
    SustainedReading<int> sustained(minutes{2}, hours{1});
    sustained.update(5, clock.monotonicNow());
    clock.advance(minutes{2});
    REQUIRE(sustained.update(5, clock.monotonicNow()) == true);
    clock.advance(minutes{1});
    sustained.update(std::nullopt, clock.monotonicNow());
    CHECK(sustained.reading() == 5);
    // The level comes back before the recovery settled.
    clock.advance(minutes{1});
    CHECK_FALSE(sustained.update(6, clock.monotonicNow()).has_value());
    CHECK(sustained.level() == true);
    CHECK(sustained.reading() == 6);
}

TEST_CASE("a level that settled false has no reading until it settles true", "[sustained]") {
    ManualClock clock;
    SustainedReading<int> sustained(minutes{1}, hours{1});
    sustained.update(std::nullopt, clock.monotonicNow());
    clock.advance(minutes{1});
    REQUIRE(sustained.update(std::nullopt, clock.monotonicNow()) == false);
    clock.advance(minutes{1});
    sustained.update(3, clock.monotonicNow());
    clock.advance(minutes{1});
    CHECK(sustained.update(4, clock.monotonicNow()) == true);
    CHECK(sustained.reading() == 4);
}

TEST_CASE("reset forgets the level and the reading and keeps the hold", "[sustained]") {
    ManualClock clock;
    SustainedReading<int> sustained(minutes{5}, hours{1});
    sustained.setHold(minutes{1});
    sustained.update(5, clock.monotonicNow());
    clock.advance(minutes{1});
    REQUIRE(sustained.update(5, clock.monotonicNow()) == true);
    sustained.reset();
    CHECK_FALSE(sustained.level().has_value());
    CHECK_FALSE(sustained.reading().has_value());
    clock.advance(minutes{1});
    sustained.update(2, clock.monotonicNow());
    clock.advance(minutes{1});
    CHECK(sustained.update(2, clock.monotonicNow()) == true);
}

/// Keeps the lowest reading of a run.
int lowest(const int& kept, const int& sample) { return sample < kept ? sample : kept; }

TEST_CASE("the reading is the one that the rule keeps of the run", "[sustained]") {
    ManualClock clock;
    SustainedReading<int> sustained(minutes{3}, hours{1}, lowest);
    for (const int value : {9, 5, 8, 7}) {
        sustained.update(value, clock.monotonicNow());
        clock.advance(minutes{1});
    }
    // The level settled on the fourth sample, the run keeps its lowest value.
    CHECK(sustained.level() == true);
    CHECK(sustained.reading() == 5);
    // The run goes on while the level is true, also through a recovery that restarts.
    sustained.update(std::nullopt, clock.monotonicNow());
    clock.advance(minutes{1});
    sustained.update(3, clock.monotonicNow());
    clock.advance(minutes{1});
    sustained.update(std::nullopt, clock.monotonicNow());
    CHECK(sustained.level() == true);
    CHECK(sustained.reading() == 3);
}

TEST_CASE("a sample that does not qualify ends the run before the level is true", "[sustained]") {
    ManualClock clock;
    SustainedReading<int> sustained(minutes{3}, hours{1}, lowest);
    sustained.update(2, clock.monotonicNow());
    clock.advance(minutes{1});
    sustained.update(std::nullopt, clock.monotonicNow());
    for (const int value : {9, 8, 7, 6}) {
        clock.advance(minutes{1});
        sustained.update(value, clock.monotonicNow());
    }
    CHECK(sustained.level() == true);
    // The low value of the old run is not part of the new one.
    CHECK(sustained.reading() == 6);
}

TEST_CASE("a gap before the level is true ends the run", "[sustained]") {
    ManualClock clock;
    SustainedReading<int> sustained(minutes{2}, minutes{1}, lowest);
    sustained.update(2, clock.monotonicNow());
    clock.advance(minutes{5});
    for (const int value : {9, 8, 7}) {
        sustained.update(value, clock.monotonicNow());
        clock.advance(minutes{1});
    }
    CHECK(sustained.level() == true);
    CHECK(sustained.reading() == 7);
}

TEST_CASE("a gap while the level is true keeps the run", "[sustained]") {
    ManualClock clock;
    SustainedReading<int> sustained(minutes{1}, minutes{1}, lowest);
    sustained.update(5, clock.monotonicNow());
    clock.advance(minutes{1});
    REQUIRE(sustained.update(6, clock.monotonicNow()) == true);
    clock.advance(minutes{5});
    sustained.update(4, clock.monotonicNow());
    CHECK(sustained.reading() == 4);
}

TEST_CASE("the hold that the level settled with stays after the hold changes", "[sustained]") {
    ManualClock clock;
    SustainedReading<int> sustained(minutes{1}, hours{1});
    sustained.update(5, clock.monotonicNow());
    clock.advance(minutes{1});
    REQUIRE(sustained.update(5, clock.monotonicNow()) == true);
    sustained.setHold(minutes{15});
    CHECK(sustained.settledHold() == minutes{1});
    // It goes with the level, and the next one settles with the hold of its time.
    clock.advance(minutes{1});
    sustained.update(std::nullopt, clock.monotonicNow());
    clock.advance(minutes{15});
    REQUIRE(sustained.update(std::nullopt, clock.monotonicNow()) == false);
    sustained.update(5, clock.monotonicNow());
    clock.advance(minutes{15});
    REQUIRE(sustained.update(5, clock.monotonicNow()) == true);
    CHECK(sustained.settledHold() == minutes{15});
}

}  // namespace
}  // namespace marmot
