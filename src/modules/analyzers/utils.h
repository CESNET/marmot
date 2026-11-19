#pragma once

#include <cmath>
#include <string>

namespace marmot {

/// Returns @p value rounded to a whole number, as text.
inline std::string whole(double value) { return std::to_string(std::lround(value)); }

}  // namespace marmot
