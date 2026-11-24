#include "core/retry.h"

#include <algorithm>

#include "core/clock.h"

namespace marmot {

Duration RetryBackoff::afterFailure() {
    const Duration wait = next_;
    next_ = std::min(next_ * 2, policy_.max_backoff);
    return wait;
}

Duration RetryBackoff::afterRateLimit(Duration asked) const {
    return std::clamp(asked, policy_.min_wait, policy_.max_wait);
}

}  // namespace marmot
