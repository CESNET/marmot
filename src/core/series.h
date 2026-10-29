#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "core/clock.h"

namespace marmot {

/// How a series is kept at one resolution.
struct SeriesTier {
    Duration step;    ///< The width of a bucket.
    size_t capacity;  ///< How many buckets are kept, the oldest one is overwritten.
};

/// One point of a query: the start of a bucket and the average of its samples.
struct SeriesPoint {
    TimePoint time;  ///< The start of the bucket.
    double value;    ///< The average of the samples in the bucket.
};

/// The answer to Series::query().
struct SeriesQueryResult {
    Duration step{};                  ///< The width of one point, zero for an empty series.
    std::vector<SeriesPoint> points;  ///< The buckets that have data, oldest first.
};

/// Returns the tiers of the series of the sources: an hour at 10 s and a day at 5 min.
inline std::vector<SeriesTier> defaultTiers() {
    return {{.step = std::chrono::seconds{10}, .capacity = 360},
            {.step = std::chrono::minutes{5}, .capacity = 288}};
}

/// The history of one measurement in RAM, at one or more resolutions.
///
/// Every tier is a ring of buckets of a fixed width, allocated at construction, so the memory
/// is bounded. A bucket holds the average of the samples that fall into it, which makes a
/// coarse tier the average over its step without a separate downsampling. The tiers are given
/// finest first, and a tier needs a positive step and a capacity of at least one.
class Series {
  public:
    /// Creates an empty series with the given @p tiers, finest first.
    explicit Series(const std::vector<SeriesTier>& tiers);

    /// Adds the sample @p value taken at @p time.
    ///
    /// The @p time must not be before the start of the clock, a sample that is, is ignored.
    /// So is a sample that is not finite, or older than the bucket that is being filled.
    /// A sample in a newer bucket closes the open one. Buckets in between stay empty.
    void add(TimePoint time, double value);

    /// A sample as it was taken.
    struct Sample {
        TimePoint time;  ///< When it was taken.
        double value;    ///< What was measured.
    };

    /// Returns the latest sample, or std::nullopt if there is none.
    std::optional<Sample> last() const { return last_; }

    /// Returns the buckets between @p from and @p to (both inclusive), in about @p max_points.
    ///
    /// The tier is the finest one whose span (capacity times step) reaches back to @p from, counted
    /// from the latest sample, or the coarsest one if none does. Buckets without data are left out.
    /// If the range holds more buckets than @p max_points, runs of neighbouring buckets are merged
    /// into one point (the average of those that have data). The length of a run is the range in
    /// buckets divided by @p max_points, rounded up, so the step of the result is a multiple of the
    /// step of the tier that depends on the range and the tier only. The runs start at multiples of
    /// their length counted in buckets from the clock start, and a point is stamped with the start
    /// of its first bucket. Buckets before the first run are left out, and the last run may make
    /// the result one point longer than @p max_points.
    SeriesQueryResult query(TimePoint from, TimePoint to, size_t max_points) const;

  private:
    /// One resolution, with the bucket that is being filled.
    struct Tier {
        Duration step;            ///< The width of a bucket.
        std::vector<float> ring;  ///< The averages of closed buckets, NaN where empty.
        int64_t open = 0;         ///< The number of the newest bucket, valid if has_open.
        bool has_open = false;    ///< Set once the first sample arrived.
        double open_sum = 0;      ///< The sum of the samples in the open bucket.
        uint32_t open_count = 0;  ///< How many samples are in the open bucket.

        /// Returns the number of the bucket that holds @p time.
        int64_t bucketOf(TimePoint time) const;

        /// Returns the value of bucket @p bucket, NaN if it has none or is out of the ring.
        double valueOf(int64_t bucket) const;

        /// Returns the number of the oldest bucket that the ring holds, negative early on.
        int64_t oldest() const;
    };

    std::vector<Tier> tiers_;     ///< Finest first.
    std::optional<Sample> last_;  ///< The latest sample.
};

}  // namespace marmot
