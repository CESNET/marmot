#pragma once

#include <chrono>
#include <optional>

#include "core/clock.h"

namespace marmot {

/// A condition that counts as held or cleared only after it stayed so for the hold time.
///
/// The hold applies in both directions, so a condition that flickers inside it changes nothing.
/// The settled level is unknown until the first level has stayed for the hold time.
///
/// The raw levels must come at the pace of their source. A level that follows the previous one
/// after more than the maximum gap (the source failed or skipped samples) does not count as a
/// continuation: the change that waits to settle starts again from it, and the settled level stays.
///
/// A level settles once it has lasted the hold time less kHoldMargin. A source that samples at the
/// pace of the hold time delivers two samples a few milliseconds short of it, and without the
/// margin a hold of one interval would need a third sample.
class Sustained {
  public:
    /// How much shorter than the hold time a level may last and still settle.
    static constexpr Duration kHoldMargin = std::chrono::seconds{1};

    /// Creates the helper with the hold time @p hold and the longest time @p max_gap between two
    /// levels that still belong together.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
    Sustained(Duration hold, Duration max_gap) : hold_(hold), max_gap_(max_gap) {}

    /// Changes the hold time, for a reload of the configuration. A change that is pending keeps
    /// the time it started at.
    void setHold(Duration hold) { hold_ = hold; }

    /// Returns the settled level, unknown before the first one settles.
    std::optional<bool> level() const { return level_; }

    /// Takes the raw level at @p now.
    /// @return The new settled level if it changed, including the first settled level after the
    /// start, otherwise std::nullopt.
    std::optional<bool> update(bool raw, TimePoint now);

  private:
    /// A raw level that differs from the settled one.
    struct Pending {
        bool raw;         ///< The level.
        TimePoint since;  ///< When it started.
    };

    Duration hold_;                   ///< How long a level must last to settle.
    Duration max_gap_;                ///< The longest time between two levels of a change.
    std::optional<TimePoint> last_;   ///< When the previous level came.
    std::optional<bool> level_;       ///< The settled level.
    std::optional<Pending> pending_;  ///< The change that waits to settle.
};

}  // namespace marmot
