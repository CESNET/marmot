#include "modules/analyzers/sustained.h"

#include <optional>

#include "core/clock.h"

namespace marmot {

std::optional<bool> Sustained::update(bool raw, TimePoint now) {
    // A level after a gap starts the count again, as if nothing was known in between.
    if (last_ && now - *last_ > max_gap_) {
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
    return raw;
}

}  // namespace marmot
