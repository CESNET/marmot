#include "openwrt/uloop.h"

extern "C" {
#include <libubox/uloop.h>
}

#include <chrono>
#include <climits>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <utility>

#include "core/clock.h"
#include "core/timer.h"

namespace marmot {

namespace {

/// Tells whether an instance exists, because the loop of libubox is global.
bool g_exists = false;  // NOLINT(readability-identifier-naming)

/// Converts @p delay to the milliseconds of uloop, rounded up and clamped to what an int holds.
int toMilliseconds(Duration delay) {
    const auto ms = std::chrono::ceil<std::chrono::milliseconds>(delay).count();
    if (ms < 0) {
        return 0;
    }
    return ms > INT_MAX ? INT_MAX : static_cast<int>(ms);
}

/// A timer on a uloop_timeout.
class UloopTimer final : public Timer {
  public:
    /// Creates a stopped timer that calls @p callback when it fires.
    explicit UloopTimer(std::move_only_function<void()> callback) : callback_(std::move(callback)) {
        node_.cb = &UloopTimer::onTimeout;
        node_.owner = this;
    }

    ~UloopTimer() override { stop(); }

    UloopTimer(const UloopTimer&) = delete;
    UloopTimer& operator=(const UloopTimer&) = delete;

    void start(Duration delay) override { uloop_timeout_set(&node_, toMilliseconds(delay)); }

    void stop() override { uloop_timeout_cancel(&node_); }

  private:
    /// The uloop_timeout that knows its timer, so that the C callback can find it again.
    struct Node : uloop_timeout {
        UloopTimer* owner = nullptr;  ///< The timer that contains this node.
    };

    /// Called by uloop after it disarmed the timeout, so the callback may re-arm the timer.
    static void onTimeout(uloop_timeout* timeout) {
        static_cast<Node*>(timeout)->owner->callback_();
    }

    std::move_only_function<void()> callback_;  ///< Called when the timer fires.
    Node node_{};                               ///< Registered with uloop while armed.
};

}  // namespace

std::expected<std::unique_ptr<Uloop>, std::string> Uloop::create() {
    if (g_exists) {
        return std::unexpected("the uloop exists already");
    }
    if (uloop_init() != 0) {
        return std::unexpected("uloop_init failed");
    }
    g_exists = true;
    return std::unique_ptr<Uloop>(new Uloop());
}

Uloop::~Uloop() {
    uloop_done();
    g_exists = false;
}

int Uloop::run() { return uloop_run(); }

void Uloop::runOnce(Duration max_wait) { uloop_run_timeout(toMilliseconds(max_wait)); }

void Uloop::stop() { uloop_end(); }

/// The uloop_fd together with the callback, so that the C callback can find it again.
struct UloopFd::Impl : uloop_fd {
    /// Starts unregistered.
    Impl() : uloop_fd{} {}

    /// Called by uloop when the descriptor is readable.
    static void onEvent(uloop_fd* node, unsigned int /*events*/) {
        static_cast<Impl*>(node)->callback();
    }

    std::move_only_function<void()> callback;  ///< Called when the descriptor is readable.
};

UloopFd::UloopFd(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

UloopFd::~UloopFd() { uloop_fd_delete(impl_.get()); }

std::expected<std::unique_ptr<UloopFd>, std::string> UloopFd::add(
    int fd, std::move_only_function<void()> on_readable) {
    auto impl = std::make_unique<Impl>();
    impl->fd = fd;
    impl->cb = &Impl::onEvent;
    impl->callback = std::move(on_readable);
    if (uloop_fd_add(impl.get(), ULOOP_READ) != 0) {
        return std::unexpected("uloop_fd_add failed");
    }
    return std::unique_ptr<UloopFd>(new UloopFd(std::move(impl)));
}

std::unique_ptr<Timer> UloopTimerFactory::create(std::move_only_function<void()> callback) {
    return std::make_unique<UloopTimer>(std::move(callback));
}

}  // namespace marmot
