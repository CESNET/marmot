#include "tests/support/private_ubusd.h"

#include <signal.h>  // NOLINT(modernize-deprecated-headers): kill() is not in <csignal>.
#include <spawn.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <expected>
#include <memory>
#include <string>
#include <thread>

namespace marmot::test {

namespace {

/// Where CMake found ubusd, empty if it did not.
constexpr const char* kUbusdPath = MARMOT_UBUSD_PATH;

/// Tells whether something listens on the Unix socket @p path.
///
/// The file exists before ubusd calls listen(), so only a connection shows that it is ready.
bool accepts(const std::string& path) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) {
        return false;
    }
    path.copy(address.sun_path, path.size());
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    const bool connected =
        connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0;
    close(fd);
    return connected;
}

/// How long ubusd gets to create its socket.
constexpr std::chrono::seconds kStartTimeout{5};

}  // namespace

std::expected<std::unique_ptr<PrivateUbusd>, std::string> PrivateUbusd::start() {
    if (kUbusdPath[0] == '\0') {
        return std::unexpected("ubusd was not found at build time");
    }
    std::unique_ptr<PrivateUbusd> ubusd(new PrivateUbusd());

    std::string program = kUbusdPath;
    std::string option = "-s";
    std::array<char*, 4> argv = {program.data(), option.data(), ubusd->socket_path_.data(),
                                 nullptr};
    if (posix_spawn(&ubusd->pid_, kUbusdPath, nullptr, nullptr, argv.data(), environ) != 0) {
        ubusd->pid_ = -1;
        return std::unexpected("cannot start ubusd");
    }

    const auto deadline = std::chrono::steady_clock::now() + kStartTimeout;
    while (!accepts(ubusd->socket_path_)) {
        if (std::chrono::steady_clock::now() > deadline) {
            return std::unexpected("ubusd did not accept connections in time");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    return ubusd;
}

PrivateUbusd::~PrivateUbusd() {
    if (pid_ > 0) {
        kill(pid_, SIGTERM);
        int status = 0;
        waitpid(pid_, &status, 0);
    }
}

}  // namespace marmot::test
