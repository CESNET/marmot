#include "tests/support/run_loop.h"

#include <chrono>

#include <catch2/catch_test_macros.hpp>

#include "openwrt/uloop.h"

namespace marmot::test {
namespace {

TEST_CASE("runUntil tells whether the condition was reached", "[run_loop]") {
    const auto loop = Uloop::create().value();
    CHECK(runUntil([] { return true; }));
    CHECK_FALSE(runUntil([] { return false; }, std::chrono::milliseconds{20}));
}

}  // namespace
}  // namespace marmot::test
