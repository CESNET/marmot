#include "core/random_id.h"

#include <cstdint>

#include <catch2/catch_test_macros.hpp>

namespace marmot {
namespace {

TEST_CASE("random ids are in [1, 2^53) and differ", "[random_id]") {
    uint64_t previous = 0;
    for (int i = 0; i < 1000; ++i) {
        const uint64_t id = randomId();
        CHECK(id >= 1);
        CHECK(id < kIdEnd);
        CHECK(id != previous);
        previous = id;
    }
}

}  // namespace
}  // namespace marmot
