#pragma once

#include <cstdint>

namespace marmot {

/// The first number that is not an id, 2^53.
///
/// Ids are shown as JSON, whose readers (JavaScript) hold integers exactly only up to this.
inline constexpr uint64_t kIdEnd = uint64_t{1} << 53;

/// Returns a random number in [1, kIdEnd) from the system source of randomness.
///
/// Aborts if the system has none, which a running OpenWrt always does.
uint64_t randomId();

}  // namespace marmot
