#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "core/module.h"
#include "core/series.h"

namespace marmot::test {

/// Returns the ids that @p module lists through forEachSeries(), in its order.
inline std::vector<std::string> seriesIds(const Module& module) {
    std::vector<std::string> ids;
    module.forEachSeries(
        [&ids](std::string_view id, const Series& /*series*/) { ids.emplace_back(id); });
    return ids;
}

}  // namespace marmot::test
