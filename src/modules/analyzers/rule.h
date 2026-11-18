#pragma once

#include "core/clock.h"
#include "core/module.h"

namespace marmot {

/// Counts one detection of a rule in @p status, which is the status of its module, and sets
/// `last_data` to @p now.
///
/// A rule counts what it detected, including a detection that an ignore rule keeps from opening
/// an alert.
void countAlert(ModuleStatus& status, TimePoint now);

}  // namespace marmot
