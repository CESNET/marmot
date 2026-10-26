#pragma once

#include <sys/types.h>

#include <expected>
#include <memory>
#include <string>

#include "tests/support/temp_dir.h"

namespace marmot::test {

/// A `ubusd` of its own, for tests of the ubus wrappers and of the daemon.
///
/// It listens on a socket in a private directory, so that tests need neither root nor the ubusd of
/// the system. CMake requires ubusd when the tests are built, so a test whose ubusd does not start
/// fails. The process is stopped and the socket removed when the object is destroyed.
class PrivateUbusd {
  public:
    /// Starts ubusd and waits until its socket accepts connections.
    ///
    /// Returns the reason (cannot start, not ready in time) as the error.
    static std::expected<std::unique_ptr<PrivateUbusd>, std::string> start();

    PrivateUbusd(const PrivateUbusd&) = delete;
    PrivateUbusd& operator=(const PrivateUbusd&) = delete;
    ~PrivateUbusd();

    /// Returns the path of the socket to connect to.
    const std::string& socketPath() const { return socket_path_; }

  private:
    /// Creates the directory, without a process yet.
    PrivateUbusd() : socket_path_(dir_.file("ubus.sock")) {}

    TempDir dir_;              ///< Holds the socket, removed after the process stopped.
    std::string socket_path_;  ///< Socket of the process, inside dir_.
    pid_t pid_ = -1;           ///< The ubusd process, -1 before it was started.
};

}  // namespace marmot::test
