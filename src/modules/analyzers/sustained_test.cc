#include "modules/analyzers/sustained.h"

#include <chrono>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"
#include "tests/support/manual_clock.h"

namespace marmot {
namespace {

using std::chrono::minutes;
using test::ManualClock;

TEST_CASE("the first level settles after the hold time", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{15});
    CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
    clock.advance(minutes{14});
    CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
    clock.advance(minutes{1});
    CHECK(sustained.update(true, clock.monotonicNow()) == true);
    CHECK_FALSE(sustained.update(true, clock.monotonicNow()).has_value());
}

TEST_CASE("a flip before the first level starts the count again", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{10});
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
    Sustained sustained(minutes{5});
    CHECK_FALSE(sustained.update(false, clock.monotonicNow()).has_value());
    clock.advance(minutes{5});
    CHECK(sustained.update(false, clock.monotonicNow()) == false);
}

TEST_CASE("a change settles only when it lasts, in both directions", "[sustained]") {
    ManualClock clock;
    Sustained sustained(minutes{10});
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
    Sustained instant(Duration::zero());
    CHECK(instant.update(true, clock.monotonicNow()) == true);
    CHECK(instant.update(false, clock.monotonicNow()) == false);

    Sustained sustained(minutes{30});
    sustained.update(true, clock.monotonicNow());
    clock.advance(minutes{5});
    sustained.setHold(minutes{5});
    CHECK(sustained.update(true, clock.monotonicNow()) == true);
}

}  // namespace
}  // namespace marmot
