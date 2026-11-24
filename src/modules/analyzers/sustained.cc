#include "modules/analyzers/sustained.h"

#include <algorithm>
#include <optional>

#include "core/clock.h"

namespace marmot {

std::optional<bool> Sustained::update(bool raw, std::optional<double> value, TimePoint now) {
    const bool gap = last_ && now - *last_ > max_gap_;
    // Until the level is true a sample that breaks the run starts the range again.
    if (level_ != true && (gap || !raw)) {
        range_.reset();
    }
    if (raw && value) {
        range_ = range_ ? Range{.min = std::min(range_->min, *value),
                                .max = std::max(range_->max, *value)}
                        : Range{.min = *value, .max = *value};
    }

    // A level after a gap starts the count again, as if nothing was known in between.
    if (gap) {
        pending_.reset();
    }
    last_ = now;
    if (level_ == raw) {
        pending_.reset();
        return std::nullopt;
    }
    // Before the first level the raw level can be either, so a flip starts the count again.
    if (!pending_ || pending_->raw != raw) {
        pending_ = Pending{.raw = raw, .since = now};
    }
    if (now - pending_->since < hold_ - kHoldMargin) {
        return std::nullopt;
    }
    level_ = raw;
    pending_.reset();
    if (raw) {
        settled_hold_ = hold_;
    } else {
        range_.reset();
        settled_hold_.reset();
    }
    return raw;
}

}  // namespace marmot
