#pragma once

#include <cstddef>
#include <optional>
#include <string>

namespace marmot {

/// The bound for the small files of /proc, /sys and /etc that the daemon and the sources read.
inline constexpr size_t kMaxSmallFileBytes = size_t{256} * 1024;

/// Reads the whole file at @p path.
///
/// Returns std::nullopt if the file cannot be read or is longer than @p max_bytes, so the
/// memory used stays bounded whatever the file holds.
std::optional<std::string> readFile(const std::string& path, size_t max_bytes);

}  // namespace marmot
