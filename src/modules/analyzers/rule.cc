#include "modules/analyzers/rule.h"

#include "core/clock.h"
#include "core/module.h"

namespace marmot {

void countAlert(ModuleStatus& status, TimePoint now) {
    ++status.counters["alerts"];
    status.last_data = now;
}

}  // namespace marmot
