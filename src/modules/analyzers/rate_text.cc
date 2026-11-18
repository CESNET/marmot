#include "modules/analyzers/rate_text.h"

#include <cmath>
#include <string>

namespace marmot {

std::string whole(double value) { return std::to_string(std::lround(value)); }

}  // namespace marmot
