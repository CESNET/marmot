#include "core/series.h"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <vector>

#include "core/clock.h"

namespace marmot {

namespace {

constexpr float kEmpty = std::numeric_limits<float>::quiet_NaN();

}  // namespace

int64_t Series::Tier::bucketOf(TimePoint time) const {
    const int64_t ticks = time.time_since_epoch().count();
    const int64_t width = step.count();
    // Floor division, so that a time before the epoch still has a bucket of its own.
    return (ticks / width) - (ticks % width < 0 ? 1 : 0);
}

int64_t Series::Tier::oldest() const { return open - static_cast<int64_t>(ring.size()) + 1; }

double Series::Tier::valueOf(int64_t bucket) const {
    if (!has_open || bucket > open || bucket < std::max<int64_t>(oldest(), 0)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    if (bucket == open) {
        return open_sum / static_cast<double>(open_count);
    }
    const auto slot = static_cast<size_t>(bucket % static_cast<int64_t>(ring.size()));
    return static_cast<double>(ring[slot]);
}

Series::Series(const std::vector<SeriesTier>& tiers) {
    tiers_.reserve(tiers.size());
    for (const SeriesTier& tier : tiers) {
        Tier& added = tiers_.emplace_back();
        added.step = std::max(tier.step, Duration{1});
        added.ring.assign(std::max<size_t>(tier.capacity, 1), kEmpty);
    }
}

void Series::add(TimePoint time, double value) {
    if (!std::isfinite(value) || time < TimePoint{}) {
        return;
    }
    if (!last_ || time >= last_->time) {
        last_ = Sample{.time = time, .value = value};
    }
    for (Tier& tier : tiers_) {
        const int64_t bucket = tier.bucketOf(time);
        const auto capacity = static_cast<int64_t>(tier.ring.size());
        if (tier.has_open && bucket < tier.open) {
            continue;
        }
        if (tier.has_open && bucket > tier.open) {
            // Close the open bucket, then clear the slots of the skipped ones and the new one.
            tier.ring[static_cast<size_t>(tier.open % capacity)] =
                static_cast<float>(tier.open_sum / static_cast<double>(tier.open_count));
            for (int64_t b = std::max(tier.open + 1, bucket - capacity + 1); b < bucket; ++b) {
                tier.ring[static_cast<size_t>(b % capacity)] = kEmpty;
            }
            tier.open_sum = 0;
            tier.open_count = 0;
        }
        tier.open = bucket;
        tier.has_open = true;
        tier.open_sum += value;
        ++tier.open_count;
    }
}

SeriesQueryResult Series::query(TimePoint from, TimePoint to, size_t max_points) const {
    SeriesQueryResult result;
    if (tiers_.empty() || !tiers_.front().has_open || max_points == 0 || to < from) {
        return result;
    }
    // A tier covers a range as long as its whole span, so one that ends in the open bucket reaches
    // one bucket further back than the ring holds closed ones.
    const auto reaches = [from](const Tier& tier) {
        return tier.open - tier.bucketOf(from) <= static_cast<int64_t>(tier.ring.size());
    };
    const auto found = std::ranges::find_if(tiers_, reaches);
    const Tier* chosen = found != tiers_.end() ? &*found : &tiers_.back();
    const int64_t first = std::max({chosen->bucketOf(from), chosen->oldest(), int64_t{0}});
    const int64_t end = std::min(chosen->bucketOf(to), chosen->open);
    if (first > end) {
        return result;
    }
    // The group depends on the requested range only, and the groups start at multiples of it, so
    // that the points of a chart stay where they are while time passes.
    const int64_t range = chosen->bucketOf(to) - chosen->bucketOf(from);
    const int64_t group = std::max<int64_t>(
        1, (range + static_cast<int64_t>(max_points) - 1) / static_cast<int64_t>(max_points));
    result.step = chosen->step * group;
    const int64_t aligned = (first + group - 1) / group * group;
    for (int64_t start = aligned; start <= end; start += group) {
        double sum = 0;
        uint64_t count = 0;
        for (int64_t b = start; b < start + group && b <= end; ++b) {
            const double value = chosen->valueOf(b);
            if (!std::isnan(value)) {
                sum += value;
                ++count;
            }
        }
        if (count > 0) {
            result.points.push_back(SeriesPoint{.time = TimePoint{chosen->step * start},
                                                .value = sum / static_cast<double>(count)});
        }
    }
    return result;
}

}  // namespace marmot
