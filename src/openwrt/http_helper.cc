#include "openwrt/http_helper.h"

#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "openwrt/blob.h"
#include "openwrt/helper_process.h"
#include "openwrt/http_client.h"
#include "openwrt/uloop.h"

namespace marmot {

namespace {

/// Writes all of @p text to @p fd. Returns false on a failure.
bool writeAll(int fd, std::string_view text) {
    while (!text.empty()) {
        const ssize_t count = ::write(fd, text.data(), text.size());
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

/// A request that is a helper process.
class HelperRequest final : public HttpRequest {
  public:
    /// Starts @p program with the timeout @p timeout_ms and hands it @p request. The result goes
    /// to @p callback, never from here.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
    HelperRequest(const std::string& program, const std::string& timeout_ms,
                  const std::string& request, Duration deadline, HttpTransport::Callback callback)
        : process_(HelperProcess::start(
              program, {"--http-post", timeout_ms}, request, deadline, "HTTP helper",
              [callback =
                   std::move(callback)](std::expected<std::string, std::string> answer) mutable {
                  callback(answer ? resultOf(*answer)
                                  : HttpResult(std::unexpected(answer.error())));
              })) {}

  private:
    std::unique_ptr<HelperProcess> process_;  ///< The helper, killed with the request.
};

}  // namespace

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
HelperHttpClient::HelperHttpClient(std::string program, Duration timeout, Duration margin)
    : program_(std::move(program)), timeout_(timeout), margin_(margin) {}

HelperHttpClient::~HelperHttpClient() = default;

std::unique_ptr<HttpRequest> HelperHttpClient::post(const std::string& url,
                                                    const std::vector<HttpHeader>& headers,
                                                    std::string body, Callback callback) {
    return std::make_unique<HelperRequest>(program_, std::to_string(uloopMilliseconds(timeout_, 1)),
                                           requestJson(url, headers, body), timeout_ + margin_,
                                           std::move(callback));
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
        if (count < 0 || input.size() > HelperProcess::kMaxRequestBytes) {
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
    return writeAll(STDOUT_FILENO, answer.toJson() + "\n") ? 0 : 1;
}

}  // namespace marmot
