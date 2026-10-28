#include "openwrt/http_helper.h"

extern "C" {
#include <libubox/uloop.h>
}

#include <signal.h>  // NOLINT(modernize-deprecated-headers)
#include <spawn.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "openwrt/blob.h"
#include "openwrt/http_client.h"
#include "openwrt/uloop.h"

namespace marmot {

namespace {

/// Converts @p duration to the milliseconds of uloop, at least 1.
int milliseconds(Duration duration) {
    const auto ms = std::chrono::ceil<std::chrono::milliseconds>(duration).count();
    return static_cast<int>(std::clamp<int64_t>(ms, 1, INT_MAX));
}

/// Writes all of @p text to @p fd. Returns false on a failure. A socket is written with
/// MSG_NOSIGNAL, so that a helper that is gone does not end this process with SIGPIPE.
bool writeAll(int fd, std::string_view text, bool socket) {
    while (!text.empty()) {
        const ssize_t count = socket ? ::send(fd, text.data(), text.size(), MSG_NOSIGNAL)
                                     : ::write(fd, text.data(), text.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        text.remove_prefix(static_cast<size_t>(count));
    }
    return true;
}

/// Turns the request into the JSON line that the helper reads.
std::string requestJson(const std::string& url, const std::vector<HttpHeader>& headers,
                        const std::string& body) {
    BlobBuilder request;
    request.addString("url", url);
    {
        const auto table = request.openTable("headers");
        for (const auto& [name, value] : headers) {
            request.addString(name, value);
        }
    }
    request.addString("body", body);
    return request.toJson();
}

/// Turns the answer of the helper into the result, or an error without the URL.
HttpResult resultOf(const std::string& answer) {
    const auto parsed = BlobBuilder::fromJson(answer);
    if (!parsed) {
        return std::unexpected("the HTTP helper failed");
    }
    const BlobView view = parsed->view();
    if (const auto error = view.find("error"); error && error->asString()) {
        return std::unexpected(std::string(error->asString().value_or("")));
    }
    const auto status = view.find("status");
    const auto retry_after = view.find("retry_after");
    const auto body = view.find("body");
    if (!status || !status->asInt64() || !retry_after || !retry_after->asString() || !body ||
        !body->asString()) {
        return std::unexpected("the HTTP helper failed");
    }
    return HttpResponse{.status = static_cast<int>(status->asInt64().value_or(0)),
                        .retry_after = std::string(retry_after->asString().value_or("")),
                        .body = std::string(body->asString().value_or(""))};
}

/// A request that is a process. It ends when the process has exited and its answer is read.
class HelperRequest final : public HttpRequest {
  public:
    /// Creates a request that reports to @p callback.
    explicit HelperRequest(HttpTransport::Callback callback) : callback_(std::move(callback)) {
        deliver_.cb = &HelperRequest::onDeliver;
        deliver_.owner = this;
        deadline_.cb = &HelperRequest::onDeadline;
        deadline_.owner = this;
        input_.cb = &HelperRequest::onReadable;
        input_.owner = this;
        input_.fd = -1;
        process_.cb = &HelperRequest::onExit;
        process_.owner = this;
    }

    HelperRequest(const HelperRequest&) = delete;
    HelperRequest& operator=(const HelperRequest&) = delete;

    ~HelperRequest() override {
        uloop_timeout_cancel(&deliver_);
        uloop_timeout_cancel(&deadline_);
        kill();
    }

    /// Starts @p program with the timeout @p timeout_ms and hands it @p request. A failure is
    /// reported by the callback later, never from here.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
    void start(const std::string& program, const std::string& timeout_ms,
               const std::string& request, Duration deadline) {
        if (request.size() > HelperHttpClient::kMaxRequestBytes) {
            fail("the request is too large");
            return;
        }
        std::array<int, 2> pair{-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair.data()) != 0) {
            fail("cannot start the HTTP helper");
            return;
        }
        const int parent = pair[0];
        const pid_t pid = spawn(program, timeout_ms, pair[1]);  // NOLINT(misc-include-cleaner)
        close(pair[1]);
        if (pid < 0) {
            close(parent);
            fail("cannot start the HTTP helper");
            return;
        }
        process_.pid = pid;
        uloop_process_add(&process_);
        alive_ = true;
        input_.fd = parent;
        uloop_fd_add(&input_, ULOOP_READ);
        uloop_timeout_set(&deadline_, milliseconds(deadline));
        // The helper reads until the end of its input, which is the shutdown of this side.
        if (!writeAll(parent, request, true) || shutdown(parent, SHUT_WR) != 0) {
            kill();
            fail("cannot send the request to the HTTP helper");
        }
    }

  private:
    /// A uloop_timeout that knows its request.
    struct Timer : uloop_timeout {
        HelperRequest* owner = nullptr;  ///< The request that contains this timer.
    };
    /// A uloop_fd that knows its request.
    struct Input : uloop_fd {
        HelperRequest* owner = nullptr;  ///< The request that contains this descriptor.
    };
    /// A uloop_process that knows its request.
    struct Process : uloop_process {
        HelperRequest* owner = nullptr;  ///< The request that contains this process.
    };

    /// Starts the helper with @p socket as its standard input and output. Returns its pid, or
    /// -1. The descriptors of this process are not closed in the helper: those of marmot
    /// and of libubox are close-on-exec.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
    static pid_t spawn(const std::string& program, const std::string& timeout_ms, int socket) {
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, socket, STDIN_FILENO);
        posix_spawn_file_actions_adddup2(&actions, socket, STDOUT_FILENO);
        std::string flag = "--http-post";
        std::string path = program;
        std::string ms = timeout_ms;
        std::array<char*, 4> argv{path.data(), flag.data(), ms.data(), nullptr};
        pid_t pid = -1;
        if (posix_spawn(&pid, path.c_str(), &actions, nullptr, argv.data(), environ) != 0) {
            pid = -1;
        }
        posix_spawn_file_actions_destroy(&actions);
        return pid;
    }

    /// Reports the failure @p text on the next turn of the loop.
    void fail(std::string text) {
        uloop_timeout_cancel(&deadline_);
        result_ = std::unexpected(std::move(text));
        uloop_timeout_set(&deliver_, 0);
    }

    /// Kills the helper, if it runs, and lets go of its answer.
    void kill() {
        if (alive_) {
            ::kill(process_.pid, SIGKILL);
            // libubox reaps it, registered or not.
            uloop_process_delete(&process_);
            alive_ = false;
        }
        closeInput();
    }

    /// Stops watching the socket and closes it.
    void closeInput() {
        if (input_.fd >= 0) {
            uloop_fd_delete(&input_);
            close(input_.fd);
            input_.fd = -1;
        }
    }

    /// Reads the answer that arrived.
    static void onReadable(uloop_fd* node, unsigned int /*events*/) {
        HelperRequest& self = *static_cast<Input*>(node)->owner;
        std::array<char, 4096> buffer{};
        for (;;) {
            const ssize_t count = read(node->fd, buffer.data(), buffer.size());
            if (count > 0) {
                if (self.answer_.size() < HelperHttpClient::kMaxAnswerBytes) {
                    self.answer_.append(buffer.data(), static_cast<size_t>(count));
                }
                continue;
            }
            if (count < 0 && errno == EINTR) {
                continue;
            }
            if (count == 0 || errno != EAGAIN) {
                self.closeInput();
                self.eof_ = true;
                self.maybeEnd();
            }
            return;
        }
    }

    /// The helper exited.
    static void onExit(uloop_process* process, int /*status*/) {
        HelperRequest& self = *static_cast<Process*>(process)->owner;
        self.alive_ = false;
        self.exited_ = true;
        self.maybeEnd();
    }

    /// The helper did not finish in time.
    static void onDeadline(uloop_timeout* timer) {
        HelperRequest& self = *static_cast<Timer*>(timer)->owner;
        self.kill();
        self.fail("the HTTP helper did not answer in time");
    }

    /// Ends the request once the helper exited and its answer is read.
    void maybeEnd() {
        if (exited_ && eof_) {
            uloop_timeout_cancel(&deadline_);
            result_ = resultOf(answer_);
            uloop_timeout_set(&deliver_, 0);
        }
    }

    /// Calls the callback, once, from a turn of the loop of its own so that it may destroy the
    /// request.
    static void onDeliver(uloop_timeout* timer) {
        HelperRequest& self = *static_cast<Timer*>(timer)->owner;
        HttpTransport::Callback callback = std::move(self.callback_);
        callback(std::move(self.result_));
    }

    HttpTransport::Callback callback_;  ///< Receives the end, once.
    Timer deliver_{};                   ///< Delivers the result on a turn of the loop.
    Timer deadline_{};                  ///< Kills a helper that takes too long.
    Input input_{};                     ///< The socket to the helper, -1 when closed.
    Process process_{};                 ///< The helper.
    std::string answer_;                ///< What the helper wrote.
    HttpResult result_ = std::unexpected(std::string());  ///< What the callback gets.
    bool alive_ = false;                                  ///< The helper runs and is not reaped.
    bool exited_ = false;                                 ///< The helper exited.
    bool eof_ = false;                                    ///< The answer is complete.
};

}  // namespace

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
HelperHttpClient::HelperHttpClient(std::string program, Duration timeout, Duration margin)
    : program_(std::move(program)), timeout_(timeout), margin_(margin) {}

HelperHttpClient::~HelperHttpClient() = default;

std::unique_ptr<HttpRequest> HelperHttpClient::post(const std::string& url,
                                                    const std::vector<HttpHeader>& headers,
                                                    std::string body, Callback callback) {
    auto request = std::make_unique<HelperRequest>(std::move(callback));
    request->start(program_, std::to_string(milliseconds(timeout_)),
                   requestJson(url, headers, body), timeout_ + margin_);
    return request;
}

int runHttpPost(std::string_view timeout_ms) {
    int ms = 0;
    std::from_chars(timeout_ms.data(), timeout_ms.data() + timeout_ms.size(), ms);
    const Duration timeout =
        ms > 0 ? Duration{std::chrono::milliseconds{ms}} : HttpClient::kDefaultTimeout;

    std::string input;
    std::array<char, 4096> buffer{};
    ssize_t count = 0;
    while ((count = read(STDIN_FILENO, buffer.data(), buffer.size())) != 0) {
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0 || input.size() > HelperHttpClient::kMaxRequestBytes) {
            return 1;
        }
        input.append(buffer.data(), static_cast<size_t>(count));
    }

    BlobBuilder answer;
    const auto parsed = BlobBuilder::fromJson(input);
    const auto url = parsed ? parsed->view().find("url") : std::nullopt;
    const auto headers = parsed ? parsed->view().find("headers") : std::nullopt;
    const auto body = parsed ? parsed->view().find("body") : std::nullopt;
    if (!url || !url->asString() || !headers || !body || !body->asString()) {
        answer.addString("error", "the request of the HTTP helper is not valid");
    } else if (const auto loop = Uloop::create(); !loop) {
        answer.addString("error", loop.error());
    } else {
        std::vector<HttpHeader> fields;
        for (const auto& [name, value] : headers->children()) {
            fields.emplace_back(std::string(name), std::string(value.asString().value_or("")));
        }
        HttpClient client(timeout);
        std::optional<HttpResult> result;
        const auto request =
            client.post(std::string(url->asString().value_or("")), fields,
                        std::string(body->asString().value_or("")), [&](HttpResult r) {
                            result = std::move(r);
                            Uloop::stop();
                        });
        Uloop::run();
        if (!result) {
            answer.addString("error", "interrupted");
        } else if (!*result) {
            answer.addString("error", result->error());
        } else {
            const HttpResponse& response = **result;
            answer.addInt64("status", response.status);
            answer.addString("retry_after", response.retry_after);
            answer.addString("body", response.body);
        }
    }
    return writeAll(STDOUT_FILENO, answer.toJson() + "\n", false) ? 0 : 1;
}

}  // namespace marmot
