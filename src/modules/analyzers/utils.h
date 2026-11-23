#pragma once

#include <chrono>
#include <cmath>
#include <cstdint>
#include <string>

#include "core/clock.h"

namespace marmot {

/// Returns @p value rounded to a whole number, as text.
inline std::string whole(double value) { return std::to_string(std::lround(value)); }

/// Returns @p value rounded down to a whole number, as text.
inline std::string wholeDown(double value) {
    return std::to_string(static_cast<int64_t>(std::floor(value)));
}

/// Returns the hold time @p hold in whole minutes, as text.
inline std::string holdMinutes(Duration hold) {
    return std::to_string(std::chrono::duration_cast<std::chrono::minutes>(hold).count());
}

/// Returns the hold time @p hold in whole minutes as text: "15 min", "1 h" or "1 h 30 min".
inline std::string holdText(Duration hold) {
    const int64_t minutes = std::chrono::duration_cast<std::chrono::minutes>(hold).count();
    std::string text;
    if (minutes >= 60) {
        text = std::to_string(minutes / 60) + " h";
    }
    if (minutes < 60 || minutes % 60 != 0) {
        text += (text.empty() ? "" : " ") + std::to_string(minutes % 60) + " min";
    }
    return text;
}

}  // namespace marmot
