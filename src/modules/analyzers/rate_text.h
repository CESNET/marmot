#pragma once

#include <cstdint>
#include <string>

namespace marmot {

/// The bytes per second of a link of one megabit per second.
constexpr uint64_t kBytesPerMbit = 125000;

/// Returns @p value rounded to a whole number, as text.
std::string whole(double value);

}  // namespace marmot
