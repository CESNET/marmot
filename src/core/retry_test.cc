#include "core/retry.h"

#include <chrono>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"

namespace marmot {
namespace {

using std::chrono::hours;
using std::chrono::milliseconds;
using std::chrono::minutes;
using std::chrono::seconds;

/// The values of the notifications.
constexpr RetryPolicy kNotifier{.initial = seconds{30},
                                .max_backoff = minutes{15},
                                .min_wait = milliseconds{100},
                                .max_wait = hours{1}};
/// The values of the downloads.
constexpr RetryPolicy kDownloads{
    .initial = minutes{15}, .max_backoff = hours{6}, .min_wait = hours{1}, .max_wait = hours{24}};

TEST_CASE("failures wait twice as long each time, up to the maximum", "[retry]") {
    RetryBackoff notifier(kNotifier);
    CHECK(notifier.afterFailure() == seconds{30});
    CHECK(notifier.afterFailure() == seconds{60});
    CHECK(notifier.afterFailure() == seconds{120});
    CHECK(notifier.afterFailure() == seconds{240});
    CHECK(notifier.afterFailure() == seconds{480});
    CHECK(notifier.afterFailure() == minutes{15});
    CHECK(notifier.afterFailure() == minutes{15});

    RetryBackoff downloads(kDownloads);
    CHECK(downloads.afterFailure() == minutes{15});
    CHECK(downloads.afterFailure() == minutes{30});
    CHECK(downloads.afterFailure() == minutes{60});
    CHECK(downloads.afterFailure() == minutes{120});
    CHECK(downloads.afterFailure() == minutes{240});
    CHECK(downloads.afterFailure() == hours{6});
    CHECK(downloads.afterFailure() == hours{6});
}

TEST_CASE("a rate limit is cut to the minimum and the maximum", "[retry]") {
    const RetryBackoff notifier(kNotifier);
    CHECK(notifier.afterRateLimit(milliseconds{1}) == milliseconds{100});
    CHECK(notifier.afterRateLimit(seconds{3}) == seconds{3});
    CHECK(notifier.afterRateLimit(hours{5}) == hours{1});

    const RetryBackoff downloads(kDownloads);
    CHECK(downloads.afterRateLimit(seconds{5}) == hours{1});
    CHECK(downloads.afterRateLimit(hours{3}) == hours{3});
    CHECK(downloads.afterRateLimit(hours{100}) == hours{24});
}

TEST_CASE("a rate limit leaves the wait after failures alone", "[retry]") {
    RetryBackoff backoff(kNotifier);
    backoff.afterFailure();
    static_cast<void>(backoff.afterRateLimit(hours{5}));
    CHECK(backoff.afterFailure() == seconds{60});
}

TEST_CASE("a reset starts again with the initial wait", "[retry]") {
    RetryBackoff backoff(kDownloads);
    backoff.afterFailure();
    backoff.afterFailure();
    backoff.reset();
    CHECK(backoff.afterFailure() == minutes{15});
}

}  // namespace
}  // namespace marmot
