#pragma once

#include <expected>
#include <functional>
#include <memory>
#include <string>

#include "core/clock.h"
#include "core/timer.h"

namespace marmot {

/// Converts @p duration to the milliseconds of uloop and libuclient timeouts.
///
/// The result is rounded up and clamped to [@p minimum, INT_MAX]. A timeout that must not
/// fire at once passes 1.
int uloopMilliseconds(Duration duration, int minimum = 0);

/// The libubox main loop (uloop) of the process.
///
/// The loop is global in libubox, so the functions are static and only one instance may exist
/// (create() refuses a second one). The instance owns the initialization. It must outlive every
/// timer, ubus connection and ubus object.
///
/// SIGINT and SIGTERM end run() while the instance exists. A signal that arrives before run()
/// starts is lost, because libubox clears the cancel flag on entry. Whatever must not wait for
/// the loop (such as waiting for the storage) therefore runs on the loop, from a timer.
class Uloop {
  public:
    /// Initializes the loop, or returns the reason why it failed or why there already is one.
    static std::expected<std::unique_ptr<Uloop>, std::string> create();

    Uloop(const Uloop&) = delete;
    Uloop& operator=(const Uloop&) = delete;
    ~Uloop();

    /// Runs the loop until stop() is called or a signal arrives.
    /// @return The number of the signal that ended the loop, 0 if stop() did.
    static int run();

    /// Handles what is due and returns after one wait of at most @p max_wait.
    ///
    /// For tests that drive the loop by hand.
    static void runOnce(Duration max_wait);

    /// Makes run() return. Callbacks of the loop may call it.
    static void stop();

  private:
    Uloop() = default;
};

/// Calls a function when a file descriptor is readable, on the uloop.
///
/// It does not own the descriptor: the caller keeps it open while this object exists and closes
/// it afterwards. The registration makes the descriptor non-blocking. The descriptor is
/// watched level-triggered, so the callback runs again while data remains, and it should read
/// what it can. A pending error of the socket, such as an overrun, calls it too, and the read
/// that reports the error clears it. It must not destroy this object. The Uloop must exist
/// while this object does.
class UloopFd {
  public:
    /// Registers @p fd on the loop, or returns why that failed.
    static std::expected<std::unique_ptr<UloopFd>, std::string> add(
        int fd, std::move_only_function<void()> on_readable);

    UloopFd(const UloopFd&) = delete;
    UloopFd& operator=(const UloopFd&) = delete;

    /// Removes the registration.
    ~UloopFd();

    /// Stops or resumes the watching, which a callback may do to itself.
    /// @return Whether it worked, which only resuming can fail.
    bool setWatched(bool watched);

  private:
    struct Impl;

    /// Takes over @p impl, which is registered already.
    explicit UloopFd(std::unique_ptr<Impl> impl);

    std::unique_ptr<Impl> impl_;  ///< The registered C struct, which must not move.
};

/// Creates timers that run on the uloop.
///
/// The Uloop must exist while the timers do.
class UloopTimerFactory final : public TimerFactory {
  public:
    std::unique_ptr<Timer> create(std::move_only_function<void()> callback) override;
};

}  // namespace marmot
