#pragma once

#include <cstdint>

#include "core/alert_manager.h"

namespace marmot::test {

/// Returns an id source that counts 1, 2, 3, ..., so that the ids of a test are known.
inline IdSource countingIds() {
    return [next = uint64_t{1}]() mutable { return next++; };
}

/// Returns an id source that counts down 1000, 999, 998, ..., so that a later alert has a lower
/// id, for tests that must not take the id order for the age order.
inline IdSource fallingIds() {
    return [next = uint64_t{1000}]() mutable { return next--; };
}

}  // namespace marmot::test
