#pragma once

#include <chrono>
#include <functional>

#include "core/clock.h"

namespace marmot::test {

/// Runs the uloop for about @p duration of wall time.
void runFor(Duration duration);

/// Lets the loop deliver the messages that a ubus object removed just before queued.
///
/// libubus frees a connection with the messages that it has not handled yet, which leaks them
/// (nested synchronous requests queue them), so a test calls this before it ends.
void settleUbus();

/// Runs the uloop until @p done returns true or @p timeout of wall time has passed.
///
/// Returns whether @p done was reached, so that a test can require it.
bool runUntil(const std::function<bool()>& done, Duration timeout = std::chrono::seconds{5});

}  // namespace marmot::test
