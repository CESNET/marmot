#pragma once

#include "core/clock.h"

namespace marmot {

/// The waits between the tries of something that may fail, such as a delivery or a download.
struct RetryPolicy {
    Duration initial;      ///< The wait after the first failure.
    Duration max_backoff;  ///< The longest wait after failures.
    Duration min_wait;     ///< The shortest wait after a rate limit, whatever the server asks.
    Duration max_wait;     ///< The longest wait after a rate limit.
};

/// Tells how long to wait before the next try.
///
/// A failure that may pass waits @c initial, doubled with each further failure up to
/// @c max_backoff, until a success calls reset(). A rate limit waits what the server asked for,
/// cut to [@c min_wait, @c max_wait], and does not change the wait after failures.
class RetryBackoff {
  public:
    /// Creates a backoff that follows @p policy.
    explicit RetryBackoff(const RetryPolicy& policy) : policy_(policy), next_(policy.initial) {}

    /// Returns the wait after a failure, and doubles the next one up to the maximum.
    Duration afterFailure();

    /// Returns @p asked, cut to the minimum and the maximum wait of a rate limit.
    Duration afterRateLimit(Duration asked) const;

    /// Starts again with the initial wait, after a success.
    void reset() { next_ = policy_.initial; }

  private:
    RetryPolicy policy_;  ///< The values.
    Duration next_;       ///< The wait after the next failure.
};

}  // namespace marmot
