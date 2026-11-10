#include "openwrt/helper_process.h"

extern "C" {
#include <libubox/uloop.h>
}

#include <signal.h>  // NOLINT(modernize-deprecated-headers)
#include <spawn.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <expected>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "openwrt/uloop.h"

namespace marmot {

/// The helper, its socket and its timers. It ends when the helper has exited and its answer is
/// read.
struct HelperProcess::Impl {
    /// Creates a helper that reports to @p cb and calls itself @p label in errors.
    Impl(Callback cb, std::string label) : callback(std::move(cb)), name(std::move(label)) {
        deliver.cb = &Impl::onDeliver;
        deliver.owner = this;
        deadline.cb = &Impl::onDeadline;
        deadline.owner = this;
        input.cb = &Impl::onEvent;
        input.owner = this;
        input.fd = -1;
        process.cb = &Impl::onExit;
        process.owner = this;
    }

    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;

    ~Impl() {
        uloop_timeout_cancel(&deliver);
        uloop_timeout_cancel(&deadline);
        kill();
    }

    /// A uloop_timeout that knows its helper.
    struct Timer : uloop_timeout {
        Impl* owner = nullptr;  ///< The helper that contains this timer.
    };
    /// A uloop_fd that knows its helper.
    struct Input : uloop_fd {
        Impl* owner = nullptr;  ///< The helper that contains this descriptor.
    };
    /// A uloop_process that knows its helper.
    struct Process : uloop_process {
        Impl* owner = nullptr;  ///< The helper that contains this process.
    };

    /// Starts the helper with @p arguments and hands it @p text. A failure is reported by the
    /// callback later, never from here.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
    void start(const std::string& program, const std::vector<std::string>& arguments,
               const std::string& text, Duration limit) {
        if (text.size() > kMaxRequestBytes) {
            fail("the request is too large");
            return;
        }
        std::array<int, 2> pair{-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair.data()) != 0) {
            fail("cannot start the " + name);
            return;
        }
        const int parent = pair[0];
        const pid_t pid = spawn(program, arguments, pair[1]);  // NOLINT(misc-include-cleaner)
        close(pair[1]);
        if (pid < 0) {
            close(parent);
            fail("cannot start the " + name);
            return;
        }
        process.pid = pid;
        uloop_process_add(&process);
        alive = true;
        request = text;
        input.fd = parent;
        // The loop makes the socket non-blocking and calls onEvent as soon as it takes data.
        uloop_fd_add(&input, ULOOP_READ | ULOOP_WRITE);
        uloop_timeout_set(&deadline, uloopMilliseconds(limit, 1));
    }

    /// Starts the helper with @p socket as its standard input and output. Returns its pid, or
    /// -1. The descriptors of this process are not closed in the helper: those of marmotd
    /// and of libubox are close-on-exec, others (such as the sockets of libtrap) may be inherited
    /// by the short-lived helper.
    static pid_t spawn(const std::string& program, const std::vector<std::string>& arguments,
                       int socket) {
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, socket, STDIN_FILENO);
        posix_spawn_file_actions_adddup2(&actions, socket, STDOUT_FILENO);
        std::vector<std::string> words{program};
        words.insert(words.end(), arguments.begin(), arguments.end());
        std::vector<char*> argv;
        argv.reserve(words.size() + 1);
        // posix_spawn takes char*, although it does not change the words.
        // cppcheck-suppress-begin [constVariableReference,useStlAlgorithm]
        for (std::string& word : words) {
            argv.push_back(word.data());
        }
        // cppcheck-suppress-end [constVariableReference,useStlAlgorithm]
        argv.push_back(nullptr);
        pid_t pid = -1;
        if (posix_spawn(&pid, words[0].c_str(), &actions, nullptr, argv.data(), environ) != 0) {
            pid = -1;
        }
        posix_spawn_file_actions_destroy(&actions);
        return pid;
    }

    /// Reports the failure @p text on the next turn of the loop.
    void fail(std::string text) {
        uloop_timeout_cancel(&deadline);
        result = std::unexpected(std::move(text));
        uloop_timeout_set(&deliver, 0);
    }

    /// Kills the helper, if it runs, and lets go of its answer.
    void kill() {
        if (alive) {
            ::kill(process.pid, SIGKILL);
            // libubox reaps it, registered or not.
            uloop_process_delete(&process);
            alive = false;
        }
        closeInput();
    }

    /// Stops watching the socket and closes it.
    void closeInput() {
        if (input.fd >= 0) {
            uloop_fd_delete(&input);
            close(input.fd);
            input.fd = -1;
        }
    }

    /// Writes what the socket takes of the request, and when it is all written (also for an empty
    /// request) shuts this side down, which is the end of the request. A helper that is gone or
    /// stuck does not take the request: its exit or the deadline ends it, with the same message
    /// whether this side saw it first or not.
    void write() {
        while (written < request.size()) {
            // MSG_NOSIGNAL, so that a helper that is gone does not end this process.
            const ssize_t count =
                ::send(input.fd, request.data() + written, request.size() - written, MSG_NOSIGNAL);
            if (count < 0 && errno == EINTR) {
                continue;
            }
            if (count < 0 && errno == EAGAIN) {
                return;
            }
            if (count <= 0) {
                break;
            }
            written += static_cast<size_t>(count);
        }
        if (written == request.size()) {
            shutdown(input.fd, SHUT_WR);
        }
        // Done, or no way to write more: stop asking for the socket to be writable.
        writing_done = true;
        uloop_fd_add(&input, ULOOP_READ);
    }

    /// Reads the answer that arrived. It may close the socket.
    void read() {
        std::array<char, 4096> buffer{};
        for (;;) {
            const ssize_t count = ::read(input.fd, buffer.data(), buffer.size());
            if (count > 0) {
                if (answer.size() < kMaxAnswerBytes) {
                    answer.append(buffer.data(), static_cast<size_t>(count));
                }
                continue;
            }
            if (count < 0 && errno == EINTR) {
                continue;
            }
            if (count == 0 || errno != EAGAIN) {
                closeInput();
                eof = true;
                maybeEnd();
            }
            return;
        }
    }

    /// The socket takes more of the request or has an answer.
    static void onEvent(uloop_fd* node, unsigned int events) {
        Impl& self = *static_cast<Input*>(node)->owner;
        if ((events & ULOOP_WRITE) != 0U && !self.writing_done) {
            self.write();
        }
        // A read that finds nothing is harmless, and it reports a hangup.
        if (self.input.fd >= 0) {
            self.read();
        }
    }

    /// The helper exited.
    static void onExit(uloop_process* node, int /*status*/) {
        Impl& self = *static_cast<Process*>(node)->owner;
        self.alive = false;
        self.exited = true;
        self.maybeEnd();
    }

    /// The helper did not finish in time.
    static void onDeadline(uloop_timeout* timer) {
        Impl& self = *static_cast<Timer*>(timer)->owner;
        self.kill();
        self.fail("the " + self.name + " did not answer in time");
    }

    /// Ends once the helper exited and its answer is read.
    void maybeEnd() {
        if (exited && eof) {
            uloop_timeout_cancel(&deadline);
            result = std::move(answer);
            uloop_timeout_set(&deliver, 0);
        }
    }

    /// Calls the callback, once, from a turn of the loop of its own so that it may destroy the
    /// helper.
    static void onDeliver(uloop_timeout* timer) {
        Impl& self = *static_cast<Timer*>(timer)->owner;
        Callback callback = std::move(self.callback);
        callback(std::move(self.result));
    }

    Callback callback;          ///< Receives the end, once.
    std::string name;           ///< What the errors call the helper.
    Timer deliver{};            ///< Delivers the result on a turn of the loop.
    Timer deadline{};           ///< Kills a helper that takes too long.
    Input input{};              ///< The socket to the helper, -1 when closed.
    Process process{};          ///< The helper.
    std::string request;        ///< What is written to the helper.
    size_t written = 0;         ///< How much of the request is written.
    bool writing_done = false;  ///< The write side is shut down, or cannot be written any more.
    std::string answer;         ///< What the helper wrote.
    /// What the callback gets.
    std::expected<std::string, std::string> result = std::unexpected(std::string());
    bool alive = false;   ///< The helper runs and is not reaped.
    bool exited = false;  ///< The helper exited.
    bool eof = false;     ///< The answer is complete.
};

HelperProcess::HelperProcess(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

HelperProcess::~HelperProcess() = default;

std::unique_ptr<HelperProcess> HelperProcess::start(const std::string& program,
                                                    const std::vector<std::string>& arguments,
                                                    const std::string& request, Duration deadline,
                                                    const std::string& name, Callback callback) {
    auto impl = std::make_unique<Impl>(std::move(callback), name);
    impl->start(program, arguments, request, deadline);
    return std::unique_ptr<HelperProcess>(new HelperProcess(std::move(impl)));
}

}  // namespace marmot
