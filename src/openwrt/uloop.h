#pragma once

#include <expected>
#include <functional>
#include <memory>
#include <string>

#include "core/clock.h"
#include "core/timer.h"

namespace marmot {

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

/// Creates timers that run on the uloop.
///
/// The Uloop must exist while the timers do.
class UloopTimerFactory final : public TimerFactory {
  public:
    std::unique_ptr<Timer> create(std::move_only_function<void()> callback) override;
};

}  // namespace marmot
