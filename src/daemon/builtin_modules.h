#pragma once

#include <span>

#include "core/plugin.h"

namespace marmot {

/// Returns the factories of the modules that are built into marmotd.
///
/// The list is where the daemon links the modules of `src/modules`, so the layer below does not
/// know about it. It is empty until the first module exists.
std::span<const ModuleFactory> builtInModules();

}  // namespace marmot
