#pragma once

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "core/clock.h"
#include "openwrt/http_client.h"

namespace marmot {

/// An HTTP client that sends each request from a process of its own.
///
/// libuclient resolves the name and connects synchronously, and a dead DNS or an unreachable host
/// would hold the loop of the daemon for many seconds. The helper is the same program started
/// with `--http-post` (see runHttpPost()). It gets the request on its standard input, never in the
/// arguments, because the URL is a secret that `ps` would show, and answers on its standard
/// output. Both are one socket, so that a helper that is gone cannot raise SIGPIPE. Each request
/// has a fresh TLS context, so a library or certificates installed later are found at once.
///
/// A request that is not answered within the timeout and the margin for the name lookup is
/// killed and fails. The Uloop must exist while the client and its requests do.
class HelperHttpClient final : public HttpTransport {
  public:
    /// The most bytes of a request (the URL, headers and body), far below the socket buffer.
    static constexpr size_t kMaxRequestBytes = size_t{48} * 1024;
    /// The most bytes of an answer that are read from the helper.
    static constexpr size_t kMaxAnswerBytes = size_t{64} * 1024;
    /// The time for the name lookup, which the timeout of the helper does not cover.
    static constexpr Duration kLookupMargin = std::chrono::seconds{5};

    /// Creates a client that starts @p program for each request, which gives up after
    /// @p timeout (at least a millisecond) and is killed @p margin after that.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
    explicit HelperHttpClient(std::string program, Duration timeout = HttpClient::kDefaultTimeout,
                              Duration margin = kLookupMargin);

    HelperHttpClient(const HelperHttpClient&) = delete;
    HelperHttpClient& operator=(const HelperHttpClient&) = delete;
    ~HelperHttpClient() override;

    std::unique_ptr<HttpRequest> post(const std::string& url,
                                      const std::vector<HttpHeader>& headers, std::string body,
                                      Callback callback) override;

  private:
    std::string program_;  ///< The executable to start.
    Duration timeout_;     ///< The timeout that the helper is told.
    Duration margin_;      ///< How long after the timeout the helper is killed.
};

/// The helper side: reads one request from the standard input, sends it with an HttpClient and
/// writes the result to the standard output, as one JSON object.
///
/// @param timeout_ms The timeout of the HttpClient in milliseconds, as text.
/// @return The exit code of the process.
int runHttpPost(std::string_view timeout_ms);

}  // namespace marmot
