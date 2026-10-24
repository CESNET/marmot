#include "core/contract.h"

#include <cstdio>
#include <cstdlib>

namespace marmot {

void contractViolation(const char* message) {
    std::fprintf(stderr, "contract violation: %s\n", message);
    std::abort();
}

}  // namespace marmot
