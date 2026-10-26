#pragma once

#include <cstddef>
#include <map>
#include <optional>
#include <type_traits>
#include <utility>
#include <vector>

#include "core/contract.h"

namespace marmot {

/// A short vector that drops its oldest element when full.
///
/// For caps of a few dozen elements: dropping the front moves the rest, which is cheaper in RAM
/// and code than a node-based container.
/// @tparam T Element type.
template <typename T>
class CappedVector {
  public:
    /// Creates an empty vector holding at most @p capacity elements, and aborts if it is 0.
    explicit CappedVector(size_t capacity) : capacity_(capacity) {
        if (capacity == 0) {
            contractViolation("CappedVector: capacity must be at least 1");
        }
    }

    /// Appends @p value, first dropping the oldest element if the vector is full.
    /// @return The dropped element, if any.
    std::optional<T> push(T value) {
        std::optional<T> dropped;
        if (items_.size() == capacity_) {
            dropped = std::move(items_.front());
            items_.erase(items_.begin());
        }
        items_.push_back(std::move(value));
        return dropped;
    }

    /// Removes the element at @p pos.
    void erase(typename std::vector<T>::const_iterator pos) { items_.erase(pos); }

    /// Returns the number of elements.
    size_t size() const { return items_.size(); }
    /// Tells whether there are no elements.
    bool empty() const { return items_.empty(); }

    /// Returns the newest element (the vector must not be empty).
    const T& back() const { return items_.back(); }

    /// Returns an iterator to the oldest element.
    auto begin() { return items_.begin(); }
    /// @copydoc begin()
    auto begin() const { return items_.begin(); }
    /// Returns the end iterator.
    auto end() { return items_.end(); }
    /// @copydoc end()
    auto end() const { return items_.end(); }

  private:
    std::vector<T> items_;  ///< Oldest first.
    size_t capacity_;       ///< Maximum number of elements, at least 1.
};

/// An ordered map with a hard size limit.
///
/// insert() refuses a new key when the map is full. What to evict is the caller's decision, from
/// its own data (a last-seen time, an id): victim() finds the entry with the lowest rank under a
/// rule the caller gives, and the caller erases it, with any cleanup, before inserting.
/// @tparam K Key type, ordered.
/// @tparam V Value type.
template <typename K, typename V>
class CappedMap {
  public:
    /// Creates an empty map holding at most @p capacity entries, and aborts if it is 0.
    explicit CappedMap(size_t capacity) : capacity_(capacity) {
        if (capacity == 0) {
            contractViolation("CappedMap: capacity must be at least 1");
        }
    }

    /// Returns the value of @p key, or nullptr.
    V* find(const K& key) {
        const auto it = map_.find(key);
        return it == map_.end() ? nullptr : &it->second;
    }
    /// @copydoc find(const K&)
    const V* find(const K& key) const {
        const auto it = map_.find(key);
        return it == map_.end() ? nullptr : &it->second;
    }

    /// Inserts a new key. Aborts if @p key exists, so callers check find() first.
    /// @return The stored value, or nullptr if the map is full and nothing was inserted.
    V* insert(K key, V value) {
        if (map_.contains(key)) {
            contractViolation("CappedMap::insert: key exists");
        }
        if (full()) {
            return nullptr;
        }
        return &map_.emplace(std::move(key), std::move(value)).first->second;
    }

    /// Removes @p key and returns whether it was present.
    bool erase(const K& key) { return map_.erase(key) != 0; }

    /// Returns the key whose rank is lowest, or nullopt if no entry has a rank.
    ///
    /// One scan over all entries. Ties go to the lowest key.
    /// @param rank Called as `rank(const K&, const V&)`. Returns `std::optional` of something
    /// comparable with `<`, nullopt for entries that must not be chosen.
    template <typename Rank>
    std::optional<K> victim(Rank rank) const {
        using RankValue = typename std::invoke_result_t<Rank&, const K&, const V&>::value_type;
        const K* best = nullptr;
        std::optional<RankValue> best_rank;
        for (const auto& [key, value] : map_) {
            const std::optional<RankValue> current = rank(key, value);
            if (current && (!best_rank || *current < *best_rank)) {
                best = &key;
                best_rank = current;
            }
        }
        return best == nullptr ? std::nullopt : std::optional<K>(*best);
    }

    /// Changes the maximum number of entries to @p capacity, at least 1. Entries above a lowered
    /// capacity stay, and nothing is added until there are fewer than the capacity.
    void setCapacity(size_t capacity) {
        if (capacity == 0) {
            contractViolation("CappedMap: capacity must be at least 1");
        }
        capacity_ = capacity;
    }

    /// Returns the number of entries.
    size_t size() const { return map_.size(); }
    /// Tells whether the next insert of a new key fails.
    bool full() const { return map_.size() >= capacity_; }
    /// Tells whether there are more entries than the capacity, after it was lowered.
    bool overfull() const { return map_.size() > capacity_; }

    /// Calls @p fn(key, value) for every entry in key order. @p fn may change the value.
    ///
    /// @p fn must not insert or erase.
    template <typename Fn>
    void forEach(Fn fn) {
        for (auto& [key, value] : map_) {
            fn(key, value);
        }
    }
    /// Calls @p fn(key, value) for every entry in key order.
    template <typename Fn>
    void forEach(Fn fn) const {
        for (const auto& [key, value] : map_) {
            fn(key, value);
        }
    }

  private:
    std::map<K, V> map_;  ///< Entries by key.
    size_t capacity_;     ///< Maximum number of entries, at least 1.
};

}  // namespace marmot
