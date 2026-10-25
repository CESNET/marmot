#pragma once

#include <algorithm>
#include <cstddef>
#include <optional>
#include <utility>

#include "core/capped.h"
#include "core/clock.h"

namespace marmot {

/// The distinct values an attribute had, with when each was first and last seen.
///
/// Entries are kept least recently seen first, so a full history drops the value that has not
/// been seen for the longest time. Used for attributes that can have several values at once or
/// over time, like a device's names and addresses.
/// @tparam T Value type, comparable with `==`.
template <typename T>
class History {
  public:
    /// One value and the times it was observed.
    struct Entry {
        T value;               ///< The observed value.
        TimePoint first_seen;  ///< When the value was first observed.
        TimePoint last_seen;   ///< When the value was last observed.
    };

    /// Creates an empty history holding at most @p capacity values.
    explicit History(size_t capacity) : entries_(capacity) {}

    /// Records that @p value was seen at @p now.
    ///
    /// A known value gets a new `last_seen` and becomes the most recently seen. A new value is
    /// added, evicting the least recently seen one if the history is full.
    /// @return The evicted value, if any, so that the caller can drop what refers to it.
    std::optional<T> observe(const T& value, TimePoint now) {
        const auto it = std::ranges::find(entries_, value, &Entry::value);
        if (it != entries_.end()) {
            Entry entry = std::move(*it);
            entries_.erase(it);
            entry.last_seen = now;
            entries_.push(std::move(entry));
            return std::nullopt;
        }
        std::optional<Entry> dropped =
            entries_.push(Entry{.value = value, .first_seen = now, .last_seen = now});
        if (!dropped) {
            return std::nullopt;
        }
        return std::move(dropped->value);
    }

    /// Adds a loaded entry as the most recently seen, with the times it was stored with.
    ///
    /// Entries are loaded least recently seen first. A value that is already in the history is
    /// ignored, and a full history drops its least recently seen entry.
    void restore(const T& value, TimePoint first_seen, TimePoint last_seen) {
        if (find(value) == nullptr) {
            entries_.push(Entry{.value = value, .first_seen = first_seen, .last_seen = last_seen});
        }
    }

    /// Returns the entry of @p value, or nullptr if it is not in the history.
    const Entry* find(const T& value) const {
        const auto it = std::ranges::find(entries_, value, &Entry::value);
        return it == entries_.end() ? nullptr : &*it;
    }

    /// Returns the number of values.
    size_t size() const { return entries_.size(); }
    /// Tells whether there are no values.
    bool empty() const { return entries_.empty(); }
    /// Returns an iterator to the least recently seen entry.
    auto begin() const { return entries_.begin(); }
    /// Returns the end iterator.
    auto end() const { return entries_.end(); }

    /// Moves every stored time earlier than @p limit back by @p correction.
    ///
    /// Corrects times that were loaded with an estimated clock offset. Later times are
    /// already right.
    void shiftBefore(TimePoint limit, Duration correction) {
        for (Entry& entry : entries_) {
            entry.first_seen = shifted(entry.first_seen, limit, correction);
            entry.last_seen = shifted(entry.last_seen, limit, correction);
        }
    }

  private:
    /// Returns @p time moved back by @p correction if it is earlier than @p limit.
    static TimePoint shifted(TimePoint time, TimePoint limit, Duration correction) {
        return time < limit ? time - correction : time;
    }

    CappedVector<Entry> entries_;  ///< Least recently seen first.
};

/// The sequence of values an attribute had, newest last, for state that has one value.
///
/// The log is persisted, but whether the current value is known is not: after a restart the
/// newest entry is only the last value that was recorded, so the first report is a transition
/// even if it equals that entry.
/// @tparam T Value type, comparable with `!=`.
template <typename T>
class ChangeLog {
  public:
    /// One value and when it started.
    struct Entry {
        T value;          ///< The value.
        TimePoint since;  ///< When the value was first reported.
    };

    /// Creates an empty log holding at most @p capacity entries, with an unknown value.
    explicit ChangeLog(size_t capacity) : entries_(capacity) {}

    /// Reports the current value at @p now.
    ///
    /// An entry is appended only if the log is empty or the newest entry has another value, so
    /// the first report after a restart does not duplicate the loaded entry.
    /// @return True if this is a transition: the current value was unknown or was different.
    bool report(const T& value, TimePoint now) {
        const bool differs = entries_.empty() || entries_.back().value != value;
        if (differs) {
            entries_.push(Entry{.value = value, .since = now});
        }
        const bool transition = !known_ || differs;
        known_ = true;
        return transition;
    }

    /// Adds a loaded entry as the newest one, without making the current value known.
    ///
    /// Entries are loaded oldest first. A full log drops its oldest entry.
    void restore(const T& value, TimePoint since) {
        entries_.push(Entry{.value = value, .since = since});
    }

    /// Forgets that the current value is known (the entries stay).
    void setUnknown() { known_ = false; }

    /// Returns the newest entry even while the current value is unknown, or nullptr if
    /// the log is empty.
    const Entry* newest() const { return entries_.empty() ? nullptr : &entries_.back(); }

    /// Returns the current value, or nullopt while it is unknown.
    std::optional<T> current() const {
        if (!known_) {
            return std::nullopt;
        }
        return entries_.back().value;
    }

    /// Returns the number of entries.
    size_t size() const { return entries_.size(); }
    /// Tells whether there are no entries.
    bool empty() const { return entries_.empty(); }
    /// Returns an iterator to the oldest entry.
    auto begin() const { return entries_.begin(); }
    /// Returns the end iterator.
    auto end() const { return entries_.end(); }

    /// Moves every stored time earlier than @p limit back by @p correction.
    ///
    /// Corrects times that were loaded with an estimated clock offset. Later times are
    /// already right.
    void shiftBefore(TimePoint limit, Duration correction) {
        for (Entry& entry : entries_) {
            if (entry.since < limit) {
                entry.since -= correction;
            }
        }
    }

  private:
    CappedVector<Entry> entries_;  ///< Oldest first.
    bool known_ = false;           ///< Whether the current value was reported since start.
};

}  // namespace marmot
