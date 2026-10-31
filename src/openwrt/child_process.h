#pragma once

#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace marmot {

/// A program that runs in a process of its own and reports its end on the uloop.
///
/// The child inherits the environment and the standard streams. The descriptors of marmotd and
/// of libubox are close-on-exec, but others (such as the sockets of libtrap) may be inherited by
/// the short-lived child. It starts with the default SIGPIPE and no blocked signals, although the
/// loop ignores SIGPIPE. Destroying the object while the child runs removes the registration and
/// does not kill the child. libubox still reaps it. The Uloop must exist while this object does.
class ChildProcess {
  public:
    /// Receives the end of the child: its exit code, or 128 plus the number of the signal that
    /// killed it. It must not destroy the object.
    using ExitCallback = std::move_only_function<void(int status)>;

    /// Starts the program @p argv[0] (a path, it is not searched for) with the arguments
    /// @p argv, or returns why that failed. @p on_exit is called from the loop, once.
    static std::expected<std::unique_ptr<ChildProcess>, std::string> start(
        const std::vector<std::string>& argv, ExitCallback on_exit);

    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;

    /// Removes the registration if the child did not end yet.
    ~ChildProcess();

  private:
    struct Impl;

    /// Takes over @p impl, whose child runs and is registered.
    explicit ChildProcess(std::unique_ptr<Impl> impl);

    std::unique_ptr<Impl> impl_;  ///< The registered C struct, which must not move.
};

}  // namespace marmot
