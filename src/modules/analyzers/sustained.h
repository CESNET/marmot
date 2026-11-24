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
///
/// A sample can carry the value that it measured, and the helper keeps the range of the values of
/// the run that holds the level true. A run is the sequence of qualifying samples that leads to the
/// settled true level and keeps it. While the level is not true, a sample that does not qualify, or
/// that comes after more than the maximum gap, ends the run, and the next qualifying sample starts
/// a new one. While the level is true the run goes on, also through a recovery that is pending and
/// restarts. The range and the hold time that the level settled with go when it settles false and
/// on reset().
class Sustained {
  public:
    /// How much shorter than the hold time a level may last and still settle.
    static constexpr Duration kHoldMargin = std::chrono::seconds{1};

    /// Creates the helper with the hold time @p hold and the longest time @p max_gap between two
    /// levels that still belong together.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
    Sustained(Duration hold, Duration max_gap) : hold_(hold), max_gap_(max_gap) {}

    /// The lowest and the highest value of the run.
    struct Range {
        double min;  ///< The lowest value.
        double max;  ///< The highest value.
    };

    /// Changes the hold time, for a reload of the configuration. A change that is pending keeps
    /// the time it started at, and the hold time of a settled level stays.
    void setHold(Duration hold) { hold_ = hold; }

    /// Forgets the level, the pending change, the range and the settled hold time, as if just made.
    void reset() { *this = Sustained(hold_, max_gap_); }

    /// Returns the settled level, unknown before the first one settles.
    std::optional<bool> level() const { return level_; }

    /// Returns the range of the values of the run, valid while the level is true. It is empty
    /// if no sample of the run had a value.
    const std::optional<Range>& range() const { return range_; }

    /// Returns the hold time in effect when the level last settled true, valid while it is true.
    /// A hold time that was raised since does not make the run longer than this.
    Duration settledHold() const { return settled_hold_.value_or(hold_); }

    /// Takes the raw level at @p now. @p value is what the sample measured. A sample that
    /// qualifies may have none (nothing was measurable), it then counts toward the hold time and
    /// the run and leaves the range alone. The value of a sample that does not qualify is ignored.
    /// @return The new settled level if it changed, including the first settled level after the
    /// start, otherwise std::nullopt.
    std::optional<bool> update(bool raw, std::optional<double> value, TimePoint now);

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
    std::optional<Range> range_;      ///< The range of the values of the run.
    /// The hold time in effect when the level settled true.
    std::optional<Duration> settled_hold_;
};

}  // namespace marmot
