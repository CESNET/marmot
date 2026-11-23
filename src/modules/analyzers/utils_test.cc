#include "modules/analyzers/utils.h"

#include <chrono>

#include <catch2/catch_test_macros.hpp>

namespace marmot {
namespace {

using std::chrono::minutes;

TEST_CASE("a hold time shows in minutes, and in hours from an hour", "[utils]") {
    CHECK(holdText(minutes{1}) == "1 min");
    CHECK(holdText(minutes{15}) == "15 min");
    CHECK(holdText(minutes{59}) == "59 min");
    CHECK(holdText(minutes{60}) == "1 h");
    CHECK(holdText(minutes{90}) == "1 h 30 min");
    CHECK(holdText(minutes{120}) == "2 h");
    CHECK(holdText(minutes{0}) == "0 min");
}

TEST_CASE("a hold time shows as minutes for the details", "[utils]") {
    CHECK(holdMinutes(minutes{15}) == "15");
    CHECK(holdMinutes(minutes{90}) == "90");
}

TEST_CASE("a value is rounded down to a whole number as text", "[utils]") {
    CHECK(wholeDown(2.9) == "2");
    CHECK(wholeDown(3.0) == "3");
    CHECK(wholeDown(0.4) == "0");
    CHECK(whole(2.6) == "3");
}

}  // namespace
}  // namespace marmot
