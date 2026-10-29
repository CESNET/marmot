#include "tests/support/run_loop.h"

#include <chrono>
#include <functional>

#include "core/clock.h"
#include "openwrt/uloop.h"

namespace marmot::test {

namespace {

/// How long one turn of the loop waits for an event.
constexpr auto kStep = std::chrono::milliseconds{5};

}  // namespace

void runFor(Duration duration) {
    const auto end = std::chrono::steady_clock::now() + duration;
    while (std::chrono::steady_clock::now() < end) {
        Uloop::runOnce(kStep);
    }
}

void settleUbus() { runFor(std::chrono::milliseconds{50}); }

bool runUntil(const std::function<bool()>& done, Duration timeout) {
    const auto end = std::chrono::steady_clock::now() + timeout;
    while (!done()) {
        if (std::chrono::steady_clock::now() >= end) {
            return false;
        }
        Uloop::runOnce(kStep);
    }
    return true;
}

}  // namespace marmot::test
