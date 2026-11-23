#pragma once

#include <chrono>
#include <optional>
#include <utility>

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

/// A Sustained that keeps the reading of the run of qualifying samples that holds the level.
///
/// A run is the sequence of qualifying samples that leads to the settled true level and keeps it.
/// While the level is not true, a sample that does not qualify, or comes after more than the
/// maximum gap, ends the run, and the next qualifying sample starts a new one. While the level is
/// true the run goes on, also through a recovery that is pending and restarts. The readings of the
/// run are put together by the rule, such as the lowest one. A level that settled true always has
/// a reading, and the reading goes, with the hold time that it settled with, when the level settles
/// false and on reset().
///
/// @tparam Reading What a rule keeps of a qualifying sample, with the settings it qualified by (a
/// threshold that was edited since still belongs to its value).
template <typename Reading>
class SustainedReading {
  public:
    /// Puts the reading @p sample of a new sample together with the reading @p kept of the run
    /// so far.
    using Combine = Reading (*)(const Reading& kept, const Reading& sample);

    /// Creates the helper with the hold time @p hold and the longest time @p max_gap between two
    /// levels that still belong together. @p combine tells what the run keeps, the newest reading
    /// if it is not given.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
    SustainedReading(Duration hold, Duration max_gap, Combine combine = newest)
        : hold_(hold), max_gap_(max_gap), combine_(combine), sustained_(hold, max_gap) {}

    /// Changes the hold time, for a reload of the configuration.
    void setHold(Duration hold) {
        hold_ = hold;
        sustained_.setHold(hold);
    }

    /// Returns the hold time with which the level settled true, valid while it is true. A rule
    /// that shows it states what is always a lower bound of the run, whatever the hold is now.
    Duration settledHold() const { return settled_hold_.value_or(hold_); }

    /// Returns the settled level, unknown before the first one settles.
    std::optional<bool> level() const { return sustained_.level(); }

    /// Returns the reading of the run, valid while the level is true.
    const std::optional<Reading>& reading() const { return reading_; }

    /// Takes a sample at @p now, which qualifies if @p qualifying holds its reading.
    /// @return The new settled level if it changed, as Sustained::update().
    std::optional<bool> update(std::optional<Reading> qualifying, TimePoint now) {
        const bool gap = last_ && now - *last_ > max_gap_;
        last_ = now;
        if (!level().value_or(false) && (gap || !qualifying)) {
            reading_.reset();
        }
        const bool raw = qualifying.has_value();
        if (raw) {
            reading_ = reading_ ? combine_(*reading_, *qualifying) : std::move(*qualifying);
        }
        const std::optional<bool> changed = sustained_.update(raw, now);
        if (changed == true) {
            settled_hold_ = hold_;
        } else if (changed == false) {
            reading_.reset();
            settled_hold_.reset();
        }
        return changed;
    }

    /// Forgets the level, the pending change and the reading, as if just made.
    void reset() {
        sustained_ = Sustained(hold_, max_gap_);
        reading_.reset();
        settled_hold_.reset();
        last_.reset();
    }

  private:
    /// Returns @p sample, the default of @p combine.
    static Reading newest(const Reading& /*kept*/, const Reading& sample) { return sample; }

    Duration hold_;                   ///< The hold time, to start again on reset().
    Duration max_gap_;                ///< The longest time between two levels of a change.
    Combine combine_;                 ///< Puts a new reading together with the run.
    Sustained sustained_;             ///< Holds the raw level.
    std::optional<TimePoint> last_;   ///< When the previous sample came.
    std::optional<Reading> reading_;  ///< The reading of the run.
    /// The hold time in effect when the level settled true.
    std::optional<Duration> settled_hold_;
};

}  // namespace marmot
