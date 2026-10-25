#include "core/module.h"

namespace marmot {

// Out of line, so that plugins do not get weak copies of the vtable.
Module::~Module() = default;

}  // namespace marmot
