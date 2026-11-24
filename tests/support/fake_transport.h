#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "openwrt/http_client.h"

namespace marmot::test {

/// A request of the FakeTransport, which notes when it is cancelled.
class FakeRequest final : public HttpRequest {
  public:
    /// Notes in @p cancelled that the request is gone.
    explicit FakeRequest(std::shared_ptr<bool> cancelled) : cancelled_(std::move(cancelled)) {}

    FakeRequest(const FakeRequest&) = delete;
    FakeRequest& operator=(const FakeRequest&) = delete;
    ~FakeRequest() override { *cancelled_ = true; }

  private:
    std::shared_ptr<bool> cancelled_;  ///< Set when the request is destroyed.
};

/// A transport that records the requests and lets the test answer them.
///
/// It writes no file for a download, the test does that if it needs one.
class FakeTransport final : public HttpTransport {
  public:
    /// A request that was made.
    struct Call {
        std::string url;                  ///< Where to.
        std::string body;                 ///< What was sent, empty for a download.
        std::string path;                 ///< Where a download goes, empty for a POST.
        uint64_t max_bytes = 0;           ///< The limit of a download.
        Callback callback;                ///< Receives the answer.
        std::shared_ptr<bool> cancelled;  ///< Whether the request was destroyed.
    };

    std::unique_ptr<HttpRequest> post(const std::string& url,
                                      const std::vector<HttpHeader>& /*headers*/, std::string body,
                                      Callback callback) override {
        auto cancelled = std::make_shared<bool>(false);
        calls.push_back(Call{.url = url,
                             .body = std::move(body),
                             .path = "",
                             .max_bytes = 0,
                             .callback = std::move(callback),
                             .cancelled = cancelled});
        return std::make_unique<FakeRequest>(cancelled);
    }

    std::unique_ptr<HttpRequest> download(const std::string& url, const std::string& path,
                                          uint64_t max_bytes, Callback callback) override {
        auto cancelled = std::make_shared<bool>(false);
        calls.push_back(Call{.url = url,
                             .body = "",
                             .path = path,
                             .max_bytes = max_bytes,
                             .callback = std::move(callback),
                             .cancelled = cancelled});
        return std::make_unique<FakeRequest>(cancelled);
    }

    /// Answers the call @p index with @p result.
    void answer(size_t index, HttpResult result) {
        Callback callback = std::move(calls[index].callback);
        callback(std::move(result));
    }

    /// Answers the call @p index with a response.
    void respond(size_t index, int status, std::string retry_after = "", std::string body = "") {
        answer(index, HttpResponse{.status = status,
                                   .retry_after = std::move(retry_after),
                                   .body = std::move(body),
                                   .too_large = false});
    }

    std::vector<Call> calls;  ///< Every request so far.
};

}  // namespace marmot::test
