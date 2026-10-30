#pragma once

#include <optional>

#include "core/clock.h"

namespace marmot {

/// A condition that counts as held or cleared only after it stayed so for the hold time.
///
/// The hold applies in both directions, so a condition that flickers inside it changes nothing.
/// The settled level is unknown until the first level has stayed for the hold time.
class Sustained {
  public:
    /// Creates the helper with the hold time @p hold.
    explicit Sustained(Duration hold) : hold_(hold) {}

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
    std::optional<bool> level_;       ///< The settled level.
    std::optional<Pending> pending_;  ///< The change that waits to settle.
};

}  // namespace marmot
