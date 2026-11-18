#include "modules/analyzers/rule.h"

#include "core/clock.h"
#include "core/module.h"

namespace marmot {

Rule::~Rule() = default;

Rule::Rule(Context& context, ModuleStatus& status) : context_(context), status_(status) {}

void Rule::countAlert(TimePoint now) {
    ++status_.counters["alerts"];
    status_.last_data = now;
}

}  // namespace marmot
