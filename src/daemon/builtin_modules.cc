#include "daemon/builtin_modules.h"

#include <array>
#include <span>

#include "core/plugin.h"

namespace marmot {

namespace {

/// The modules that are built in.
constexpr std::array<ModuleFactory, 0> kBuiltIn = {};

}  // namespace

std::span<const ModuleFactory> builtInModules() { return kBuiltIn; }

}  // namespace marmot
