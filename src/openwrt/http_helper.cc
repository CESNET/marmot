#include "openwrt/http_helper.h"

#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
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
#include "openwrt/file.h"
#include "openwrt/helper_process.h"
#include "openwrt/http_client.h"
#include "openwrt/uloop.h"

namespace marmot {

namespace {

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

/// Turns the download into the JSON line that the helper reads.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::string downloadJson(const std::string& url, const std::string& path, uint64_t max_bytes) {
    BlobBuilder request;
    request.addString("url", url);
    request.addString("path", path);
    request.addInt64("max_bytes", static_cast<int64_t>(std::min<uint64_t>(max_bytes, INT64_MAX)));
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
    const auto too_large = view.find("too_large");
    if (!status || !status->asInt64() || !retry_after || !retry_after->asString() || !body ||
        !body->asString() || !too_large || !too_large->asBool()) {
        return std::unexpected("the HTTP helper failed");
    }
    return HttpResponse{.status = static_cast<int>(status->asInt64().value_or(0)),
                        .retry_after = std::string(retry_after->asString().value_or("")),
                        .body = std::string(body->asString().value_or("")),
                        .too_large = too_large->asBool().value_or(false)};
}

/// The error for a request that the helper cannot read.
constexpr const char* kInvalidRequest = "the request of the HTTP helper is not valid";

/// Reads the request from the standard input, or returns none if it cannot be read or is too
/// large.
std::optional<std::string> readInput() {
    std::string input;
    std::array<char, 4096> buffer{};
    ssize_t count = 0;
    while ((count = read(STDIN_FILENO, buffer.data(), buffer.size())) != 0) {
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0 || input.size() > HelperProcess::kMaxRequestBytes) {
            return std::nullopt;
        }
        input.append(buffer.data(), static_cast<size_t>(count));
    }
    return input;
}

/// Sends the request in the JSON text @p input and waits for the end. A request with a `path` is
/// a download, any other a POST.
HttpResult sendRequest(const std::string& input, Duration timeout) {
    const auto parsed = BlobBuilder::fromJson(input);
    const auto url = parsed ? parsed->view().find("url") : std::nullopt;
    const auto path = parsed ? parsed->view().find("path") : std::nullopt;
    const auto max_bytes = parsed ? parsed->view().find("max_bytes") : std::nullopt;
    const auto headers = parsed ? parsed->view().find("headers") : std::nullopt;
    const auto body = parsed ? parsed->view().find("body") : std::nullopt;
    if (!url || !url->asString()) {
        return std::unexpected(kInvalidRequest);
    }
    const auto loop = Uloop::create();
    if (!loop) {
        return std::unexpected(loop.error());
    }
    HttpClient client(timeout);
    std::optional<HttpResult> result;
    const auto done = [&](HttpResult r) {
        result = std::move(r);
        Uloop::stop();
    };
    std::unique_ptr<HttpRequest> request;
    if (path) {
        // A missing or negative limit is not valid.
        const int64_t limit = max_bytes ? max_bytes->asInt64().value_or(-1) : -1;
        if (!path->asString() || limit < 0) {
            return std::unexpected(kInvalidRequest);
        }
        request = client.download(std::string(url->asString().value_or("")),
                                  std::string(path->asString().value_or("")),
                                  static_cast<uint64_t>(limit), done);
    } else {
        if (!headers || !body || !body->asString()) {
            return std::unexpected(kInvalidRequest);
        }
        std::vector<HttpHeader> fields;
        for (const auto& [name, value] : headers->children()) {
            fields.emplace_back(std::string(name), std::string(value.asString().value_or("")));
        }
        request = client.post(std::string(url->asString().value_or("")), fields,
                              std::string(body->asString().value_or("")), done);
    }
    Uloop::run();
    return result.value_or(std::unexpected("interrupted"));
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
              program, {"--http-request", timeout_ms}, request, deadline, "HTTP helper",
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

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::unique_ptr<HttpRequest> HelperHttpClient::download(const std::string& url,
                                                        const std::string& path, uint64_t max_bytes,
                                                        Callback callback) {
    return std::make_unique<HelperRequest>(program_, std::to_string(uloopMilliseconds(timeout_, 1)),
                                           downloadJson(url, path, max_bytes), timeout_ + margin_,
                                           std::move(callback));
}

int runHttpHelper(std::string_view timeout_ms) {
    int ms = 0;
    std::from_chars(timeout_ms.data(), timeout_ms.data() + timeout_ms.size(), ms);
    const Duration timeout =
        ms > 0 ? Duration{std::chrono::milliseconds{ms}} : HttpClient::kDefaultTimeout;

    const std::optional<std::string> input = readInput();
    if (!input) {
        return 1;
    }
    BlobBuilder answer;
    const HttpResult result = sendRequest(*input, timeout);
    if (!result) {
        answer.addString("error", result.error());
    } else {
        answer.addInt64("status", result->status);
        answer.addString("retry_after", result->retry_after);
        answer.addString("body", result->body);
        answer.addBool("too_large", result->too_large);
    }
    return writeAll(STDOUT_FILENO, answer.toJson() + "\n") ? 0 : 1;
}

}  // namespace marmot
