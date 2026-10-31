#include "openwrt/child_process.h"

#include <signal.h>    // NOLINT(modernize-deprecated-headers)
#include <sys/wait.h>  // NOLINT(misc-include-cleaner)

#include <cerrno>
#include <chrono>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "openwrt/uloop.h"
#include "tests/support/run_loop.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;

/// Starts `sh -c <script>` and stores its exit code in @p code when it ends.
std::expected<std::unique_ptr<ChildProcess>, std::string> runScript(const std::string& script,
                                                                    std::optional<int>& code) {
    return ChildProcess::start({"/bin/sh", "-c", script}, [&code](int status) { code = status; });
}

TEST_CASE("a child that exits reports its exit code on the loop", "[child]") {
    const auto loop = Uloop::create().value();
    std::optional<int> code;
    const auto child = runScript("exit 3", code);
    REQUIRE(child.has_value());
    CHECK_FALSE(code.has_value());
    REQUIRE(test::runUntil([&] { return code.has_value(); }));
    CHECK(code == 3);
}

TEST_CASE("a child that succeeds reports zero", "[child]") {
    const auto loop = Uloop::create().value();
    std::optional<int> code;
    const auto child = runScript("true", code);
    REQUIRE(child.has_value());
    REQUIRE(test::runUntil([&] { return code.has_value(); }));
    CHECK(code == 0);
}

TEST_CASE("a child that a signal killed reports 128 plus the signal", "[child]") {
    const auto loop = Uloop::create().value();
    std::optional<int> code;
    const auto child = runScript("kill -TERM $$", code);
    REQUIRE(child.has_value());
    REQUIRE(test::runUntil([&] { return code.has_value(); }));
    CHECK(code == 128 + 15);
}

TEST_CASE("the arguments reach the program as they are", "[child]") {
    const auto loop = Uloop::create().value();
    std::optional<int> code;
    const auto child = ChildProcess::start(
        {"/bin/sh", "-c", R"([ "$1" = 'a b' ] && [ "$2" = '' ])", "sh", "a b", ""},
        [&code](int status) { code = status; });
    REQUIRE(child.has_value());
    REQUIRE(test::runUntil([&] { return code.has_value(); }));
    CHECK(code == 0);
}

TEST_CASE("a child starts with the default SIGPIPE and no blocked signals", "[child]") {
    const auto loop = Uloop::create().value();
    // The parent ignores SIGPIPE and blocks SIGUSR1, as the loop and a thread may.
    sigset_t blocked;  // NOLINT(misc-include-cleaner)
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    sigset_t previous_mask;  // NOLINT(misc-include-cleaner)
    pthread_sigmask(SIG_BLOCK, &blocked, &previous_mask);
    struct sigaction ignore{};
    ignore.sa_handler = SIG_IGN;
    struct sigaction previous_action{};
    sigaction(SIGPIPE, &ignore, &previous_action);

    std::optional<int> code;
    // The masks in /proc are hexadecimal, SIGPIPE is bit 13.
    const auto child = runScript(
        R"(ign=$(sed -n 's/^SigIgn:[[:space:]]*//p' /proc/$$/status)
           blk=$(sed -n 's/^SigBlk:[[:space:]]*//p' /proc/$$/status)
           [ $((0x$ign & 0x1000)) -eq 0 ] && [ $((0x$blk)) -eq 0 ])",
        code);
    REQUIRE(child.has_value());
    REQUIRE(test::runUntil([&] { return code.has_value(); }));
    CHECK(code == 0);

    sigaction(SIGPIPE, &previous_action, nullptr);
    pthread_sigmask(SIG_SETMASK, &previous_mask, nullptr);
}

TEST_CASE("a program that does not exist cannot be started", "[child]") {
    const auto loop = Uloop::create().value();
    bool called = false;
    const auto child = ChildProcess::start({"/nonexistent/marmot-program"},
                                           [&called](int /*status*/) { called = true; });
    CHECK_FALSE(child.has_value());
    test::runFor(milliseconds{50});
    CHECK_FALSE(called);
    CHECK_FALSE(ChildProcess::start({}, [](int /*status*/) {}).has_value());
}

TEST_CASE("a child that outlives its object is reaped and reports nothing", "[child]") {
    const auto loop = Uloop::create().value();
    std::optional<int> code;
    auto child = runScript("sleep 0.2", code);
    REQUIRE(child.has_value());
    child->reset();
    test::runFor(milliseconds{600});
    CHECK_FALSE(code.has_value());
    // libubox waited for it, so no child is left.
    // NOLINTNEXTLINE(misc-include-cleaner)
    CHECK(waitpid(-1, nullptr, WNOHANG) == -1);
    CHECK(errno == ECHILD);
}

}  // namespace
}  // namespace marmot
