#include "core/timer.h"

namespace marmot {

// Out of line, so that plugins do not get weak copies of the vtables.
Timer::~Timer() = default;
TimerFactory::~TimerFactory() = default;

}  // namespace marmot
