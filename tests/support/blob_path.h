#pragma once

#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "openwrt/blob.h"

namespace marmot::test {

/// The names of the members to follow from a table down to a value.
using Path = std::initializer_list<std::string_view>;

/// Follows @p path from @p root, std::nullopt if a member is missing.
inline std::optional<BlobView> valueAt(const BlobView& root, Path path) {
    BlobView current = root;
    for (const std::string_view name : path) {
        const auto next = current.find(name);
        if (!next) {
            return std::nullopt;
        }
        current = *next;
    }
    return current;
}

/// Tells whether there is a member at @p path.
inline bool hasAt(const BlobView& root, Path path) { return valueAt(root, path).has_value(); }

/// Returns the string at @p path, empty if there is none.
inline std::string stringAt(const BlobView& root, Path path) {
    const auto value = valueAt(root, path);
    return std::string(value ? value->asString().value_or("") : "");
}

/// Returns the integer at @p path, -1 if there is none.
inline int64_t numberAt(const BlobView& root, Path path) {
    const auto value = valueAt(root, path);
    return value ? value->asInt64().value_or(-1) : -1;
}

/// Returns the floating point number at @p path, -1 if there is none.
inline double realAt(const BlobView& root, Path path) {
    const auto value = valueAt(root, path);
    return value ? value->asDouble().value_or(-1) : -1;
}

/// Returns the boolean at @p path, false if there is none.
inline bool flagAt(const BlobView& root, Path path) {
    const auto value = valueAt(root, path);
    return value && value->asBool().value_or(false);
}

/// Returns the items of the array at @p path, none if there is none.
inline std::vector<BlobView> itemsAt(const BlobView& root, Path path) {
    std::vector<BlobView> items;
    if (const auto value = valueAt(root, path)) {
        for (const auto& [name, item] : value->children()) {
            items.push_back(item);
        }
    }
    return items;
}

}  // namespace marmot::test
