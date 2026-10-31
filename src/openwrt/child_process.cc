#include "openwrt/child_process.h"

extern "C" {
#include <libubox/uloop.h>
}

#include <signal.h>  // NOLINT(modernize-deprecated-headers)
#include <spawn.h>
#include <sys/types.h>  // NOLINT(misc-include-cleaner)
#include <sys/wait.h>   // NOLINT(misc-include-cleaner)
#include <unistd.h>

#include <cstddef>
#include <expected>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace marmot {

/// The uloop_process together with the callback, so that the C callback can find it again.
struct ChildProcess::Impl : uloop_process {
    /// Starts unregistered.
    Impl() : uloop_process{} {}

    /// Called by uloop when the child ended, after it removed the registration.
    static void onExit(uloop_process* node, int status) {
        Impl& self = *static_cast<Impl*>(node);
        self.ended = true;
        int code = 0;
        // The macros come from <sys/wait.h>.
        if (WIFEXITED(status)) {            // NOLINT(misc-include-cleaner)
            code = WEXITSTATUS(status);     // NOLINT(misc-include-cleaner)
        } else if (WIFSIGNALED(status)) {   // NOLINT(misc-include-cleaner)
            code = 128 + WTERMSIG(status);  // NOLINT(misc-include-cleaner)
        }
        self.callback(code);
    }

    ExitCallback callback;  ///< Called when the child ended.
    bool ended = false;     ///< The child ended and uloop dropped the registration.
};

ChildProcess::ChildProcess(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

ChildProcess::~ChildProcess() {
    if (!impl_->ended) {
        // libubox reaps the child, registered or not.
        uloop_process_delete(impl_.get());
    }
}

std::expected<std::unique_ptr<ChildProcess>, std::string> ChildProcess::start(
    const std::vector<std::string>& argv, ExitCallback on_exit) {
    if (argv.empty()) {
        return std::unexpected("no program to start");
    }
    // posix_spawn takes the arguments as writable C strings.
    std::vector<std::string> copy = argv;
    std::vector<char*> pointers(copy.size() + 1, nullptr);
    for (size_t i = 0; i < copy.size(); ++i) {
        pointers[i] = copy[i].data();
    }
    // The loop ignores SIGPIPE and the thread may block signals, the child gets the defaults.
    posix_spawnattr_t attributes;
    posix_spawnattr_init(&attributes);
    sigset_t defaults;  // NOLINT(misc-include-cleaner)
    sigemptyset(&defaults);
    sigaddset(&defaults, SIGPIPE);
    sigset_t blocked;  // NOLINT(misc-include-cleaner)
    sigemptyset(&blocked);
    posix_spawnattr_setsigdefault(&attributes, &defaults);
    posix_spawnattr_setsigmask(&attributes, &blocked);
    posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    pid_t pid = -1;  // NOLINT(misc-include-cleaner)
    const int spawned =
        posix_spawn(&pid, pointers[0], nullptr, &attributes, pointers.data(), environ);
    posix_spawnattr_destroy(&attributes);
    if (spawned != 0) {
        return std::unexpected("cannot start " + argv[0]);
    }
    auto impl = std::make_unique<Impl>();
    impl->pid = pid;
    impl->cb = &Impl::onExit;
    impl->callback = std::move(on_exit);
    if (uloop_process_add(impl.get()) != 0) {
        return std::unexpected("cannot watch " + argv[0]);
    }
    return std::unique_ptr<ChildProcess>(new ChildProcess(std::move(impl)));
}

}  // namespace marmot
