#include "openwrt/file.h"

#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <optional>
#include <string>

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

}  // namespace marmot
