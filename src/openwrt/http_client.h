#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "core/clock.h"

namespace marmot {

class Tls;

/// What a server answered.
struct HttpResponse {
    int status = 0;           ///< The status code, such as 204.
    std::string retry_after;  ///< The `Retry-After` header, empty if there was none.
    std::string body;         ///< The start of the body, cut to HttpClient::kMaxBodyBytes.
    /// A download whose body was longer than the limit: the status is 200 and the file is not
    /// complete.
    bool too_large = false;
};

/// Returns the wait that the `Retry-After` header of @p response asks for, if it is a positive
/// number of seconds. A date, which the header may be too, and anything else gives none. A wait
/// over a day is cut to a day, so that no value overflows the Duration.
std::optional<Duration> retryAfter(const HttpResponse& response);

/// A response, or the reason why there is none.
///
/// The error text never contains the URL, because it may hold a secret such as a webhook token.
using HttpResult = std::expected<HttpResponse, std::string>;

/// A header of a request, name and value.
using HttpHeader = std::pair<std::string, std::string>;

/// A request on its way. Destroying it cancels the request, and the callback is not called.
class HttpRequest {
  public:
    HttpRequest(const HttpRequest&) = delete;
    HttpRequest& operator=(const HttpRequest&) = delete;
    virtual ~HttpRequest();

  protected:
    HttpRequest() = default;
};

/// Sends HTTP requests. A seam, so that the logic that uses it is tested without a network.
class HttpTransport {
  public:
    /// Receives the end of a request, once. It may destroy the HttpRequest of its own request.
    using Callback = std::move_only_function<void(HttpResult)>;

    HttpTransport(const HttpTransport&) = delete;
    HttpTransport& operator=(const HttpTransport&) = delete;
    virtual ~HttpTransport();

    /// Sends a POST of @p body to @p url with @p headers, without waiting.
    ///
    /// The callback never runs before this function returns.
    virtual std::unique_ptr<HttpRequest> post(const std::string& url,
                                              const std::vector<HttpHeader>& headers,
                                              std::string body, Callback callback) = 0;

    /// Sends a GET to @p url and writes the body to the new file @p path (mode 0600, it must not
    /// exist and must not be empty), without waiting.
    ///
    /// Any status but 200 ends the request at the end of the headers, with the status and
    /// `retry_after` and no file. A 200 gives the status and an empty body once the whole body is
    /// in the file. A body of more than @p max_bytes stops the request with `too_large` set. A
    /// body that is cut short, a failure to write and every other failure give an error. After a
    /// failure and after `too_large` the file may exist and hold part of the body, which the
    /// caller removes. The callback never runs before this function returns.
    ///
    /// Limitation: libuclient reports a chunked body that is cut inside a chunk as complete, so
    /// such a body can be taken as a whole one.
    virtual std::unique_ptr<HttpRequest> download(const std::string& url, const std::string& path,
                                                  uint64_t max_bytes, Callback callback) = 0;

  protected:
    HttpTransport() = default;
};

/// An HTTP client on libuclient and the uloop.
///
/// HTTPS needs libustream-ssl, which is loaded at run time the way uclient-fetch does it, once.
/// The certificates of /etc/ssl/certs/*.crt are trusted and the server must validate. Without the
/// library an https request fails with a clear error. Redirects are not followed.
///
/// Limitation: libuclient resolves the name and connects synchronously. The timeout bounds only
/// the connect, the lookup with getaddrinfo follows the timeouts and retries of resolv.conf, so a
/// slow or dead DNS blocks the loop for that long. The daemon therefore sends its requests with a
/// HelperHttpClient, which runs this client in a process of its own. The Uloop must exist while
/// the client and its requests do.
class HttpClient final : public HttpTransport {
  public:
    /// The time that a request may wait for the connection and for the next data.
    static constexpr Duration kDefaultTimeout = std::chrono::seconds{10};
    /// The most bytes of a response body that are kept.
    static constexpr size_t kMaxBodyBytes = 4096;

    /// Creates a client whose requests give up after @p timeout (at least a millisecond).
    explicit HttpClient(Duration timeout = kDefaultTimeout);

    HttpClient(const HttpClient&) = delete;
    HttpClient& operator=(const HttpClient&) = delete;
    ~HttpClient() override;

    std::unique_ptr<HttpRequest> post(const std::string& url,
                                      const std::vector<HttpHeader>& headers, std::string body,
                                      Callback callback) override;

    std::unique_ptr<HttpRequest> download(const std::string& url, const std::string& path,
                                          uint64_t max_bytes, Callback callback) override;

  private:
    Duration timeout_;          ///< The wait for the connection and the data.
    std::unique_ptr<Tls> tls_;  ///< The TLS context, created by the first https request.
};

}  // namespace marmot
