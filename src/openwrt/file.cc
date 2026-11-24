#include "openwrt/file.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace marmot {

namespace {

/// How many bytes are read at once.
constexpr size_t kChunkBytes = size_t{4} * 1024;

/// Closes a file descriptor when it goes out of scope.
class Fd {
  public:
    explicit Fd(int fd) : fd_(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() {
        if (fd_ >= 0) {
            close(fd_);
        }
    }

    int get() const { return fd_; }

  private:
    int fd_;  ///< The descriptor, negative if the open failed.
};

}  // namespace

bool writeAll(int fd, std::string_view text) {
    while (!text.empty()) {
        const ssize_t count = write(fd, text.data(), text.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        text.remove_prefix(static_cast<size_t>(count));
    }
    return true;
}

std::optional<std::string> readFile(const std::string& path, size_t max_bytes) {
    const Fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (fd.get() < 0) {
        return std::nullopt;
    }
    std::string content;
    std::array<char, kChunkBytes> chunk{};
    while (true) {
        const ssize_t got = read(fd.get(), chunk.data(), chunk.size());
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got < 0) {
            return std::nullopt;
        }
        if (got == 0) {
            return content;
        }
        if (content.size() + static_cast<size_t>(got) > max_bytes) {
            return std::nullopt;
        }
        content.append(chunk.data(), static_cast<size_t>(got));
    }
}

std::optional<std::vector<std::string>> listDirectory(const std::string& path, size_t max_entries) {
    DIR* dir = opendir(path.c_str());
    if (dir == nullptr) {
        return std::nullopt;
    }
    std::vector<std::string> names;
    // NOLINTNEXTLINE(concurrency-mt-unsafe): readdir is safe on a stream of its own.
    while (const dirent* entry = readdir(dir)) {
        const std::string name = entry->d_name;
        if (name != "." && name != ".." && names.size() < max_entries) {
            names.push_back(name);
        }
    }
    closedir(dir);
    return names;
}

std::expected<FsStats, std::string> statFilesystem(const std::string& path) {
    struct statvfs info{};
    if (statvfs(path.c_str(), &info) != 0) {
        return std::unexpected("cannot stat the filesystem of " + path + ": " +
                               std::strerror(errno));
    }
    return FsStats{.total_bytes = static_cast<uint64_t>(info.f_blocks) * info.f_frsize,
                   .free_bytes = static_cast<uint64_t>(info.f_bavail) * info.f_frsize};
}

}  // namespace marmot
