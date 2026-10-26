#include "core/random_id.h"

#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <utility>

#include "core/contract.h"

namespace marmot {
namespace {

/// A file descriptor that is closed when it goes out of scope.
class Fd {
  public:
    /// Takes @p fd, which is not valid if it is negative.
    explicit Fd(int fd) : fd_(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }

    /// Reads @p size bytes into @p out and returns whether it got all of them.
    bool readAll(void* out, size_t size) const {
        return fd_ >= 0 && std::cmp_equal(::read(fd_, out, size), size);
    }

  private:
    int fd_;  ///< The descriptor, negative if there is none.
};

/// Fills @p value with random bits and returns whether it could.
///
/// The system call does not block, so before the kernel has gathered entropy it fails, and the
/// device file is read instead.
bool fillRandom(uint64_t& value) {
    if (std::cmp_equal(getrandom(&value, sizeof value, GRND_NONBLOCK), sizeof value)) {
        return true;
    }
    const Fd device(::open("/dev/urandom", O_RDONLY | O_CLOEXEC));
    return device.readAll(&value, sizeof value);
}

}  // namespace

uint64_t randomId() {
    uint64_t value = 0;
    // A masked value of 0 has a chance of 2^-53, so the loop all but never repeats.
    while (value == 0) {
        if (!fillRandom(value)) {
            contractViolation("randomId: no source of randomness");
        }
        value &= kIdEnd - 1;
    }
    return value;
}

}  // namespace marmot
