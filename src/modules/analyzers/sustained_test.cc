#include "modules/analyzers/sustained.h"

#include <chrono>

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

}  // namespace
}  // namespace marmot
