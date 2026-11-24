#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace marmot {

/// The bound for the small files of /proc, /sys and /etc that the daemon and the sources read.
inline constexpr size_t kMaxSmallFileBytes = size_t{256} * 1024;

/// Reads the whole file at @p path.
///
/// Returns std::nullopt if the file cannot be read or is longer than @p max_bytes, so the
/// memory used stays bounded whatever the file holds.
std::optional<std::string> readFile(const std::string& path, size_t max_bytes);

/// Writes all of @p text to the file descriptor @p fd, again after a signal and after a short
/// write. Returns false on a failure.
bool writeAll(int fd, std::string_view text);

/// Returns the names of the entries of the directory @p path, in no particular order and
/// without the entries for the directory itself and for its parent.
///
/// Returns std::nullopt if the directory cannot be read. A directory with more than
/// @p max_entries entries gives the first ones only.
std::optional<std::vector<std::string>> listDirectory(const std::string& path, size_t max_entries);

/// The size of a filesystem, from statvfs.
struct FsStats {
    uint64_t total_bytes = 0;  ///< Size of the filesystem.
    uint64_t free_bytes = 0;   ///< What a normal user can still write.
};

/// Returns the statistics of the filesystem of @p path with statvfs().
std::expected<FsStats, std::string> statFilesystem(const std::string& path);

/// Looks up the filesystem that holds a path. Tests replace statFilesystem() with their own.
using FsStatFn = std::function<std::expected<FsStats, std::string>(const std::string& path)>;

}  // namespace marmot
