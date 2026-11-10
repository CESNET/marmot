#pragma once

#include <chrono>
#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "core/clock.h"

namespace marmot {

/// A helper program that runs in a process of its own, gets one request and gives one answer.
///
/// The request goes to its standard input, never into the arguments, because it may hold secrets
/// that `ps` would show. The answer is read from its standard output. Both are one socket, so that
/// a helper that is gone cannot raise SIGPIPE. The helper reads until the end of its input, which
/// is the shutdown of the writing side, and writes its answer before it exits. The request is
/// written on the loop without blocking, whatever the helper does with it.
///
/// A helper that does not end within the deadline is killed. The Uloop must exist while the
/// object does.
class HelperProcess {
  public:
    /// The most bytes of a request. The socket takes it in one go, but the write does not rely on
    /// that.
    static constexpr size_t kMaxRequestBytes = size_t{48} * 1024;
    /// The most bytes of an answer that are read, the rest is dropped.
    static constexpr size_t kMaxAnswerBytes = size_t{64} * 1024;
    /// The time that a helper that looks up a name may need besides what it bounds itself, to be
    /// added to the deadline of the caller.
    static constexpr Duration kLookupMargin = std::chrono::seconds{5};

    /// Receives the end, once: the answer once the helper exited and closed its output, or the
    /// reason why there is none. It may destroy the HelperProcess.
    using Callback = std::move_only_function<void(std::expected<std::string, std::string>)>;

    /// Starts @p program (a path, it is not searched for) with @p arguments and hands it
    /// @p request. @p name is how the errors call the helper, such as "HTTP helper".
    ///
    /// The helper is killed after @p deadline. The callback runs from the loop, never from here,
    /// also for a failure to start. Destroying the object kills the helper and the callback does
    /// not run afterwards.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
    static std::unique_ptr<HelperProcess> start(const std::string& program,
                                                const std::vector<std::string>& arguments,
                                                const std::string& request, Duration deadline,
                                                const std::string& name, Callback callback);

    HelperProcess(const HelperProcess&) = delete;
    HelperProcess& operator=(const HelperProcess&) = delete;
    ~HelperProcess();

  private:
    struct Impl;

    /// Takes over @p impl.
    explicit HelperProcess(std::unique_ptr<Impl> impl);

    std::unique_ptr<Impl> impl_;  ///< The registered C structs, which must not move.
};

}  // namespace marmot
