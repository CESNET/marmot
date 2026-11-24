#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "openwrt/uloop.h"

namespace marmot::test {

/// A request that the server received.
struct ReceivedRequest {
    std::string method;                                        ///< Such as `POST`.
    std::string path;                                          ///< The request target.
    std::vector<std::pair<std::string, std::string>> headers;  ///< Names in lower case.
    std::string body;                                          ///< The body, a chunked one decoded.

    /// Returns the value of the header @p name (lower case), empty if there is none.
    std::string header(const std::string& name) const;
};

/// How a reply tells where its body ends.
enum class Framing : uint8_t {
    kLength,   ///< Content-Length.
    kChunked,  ///< Chunks of at most 1024 bytes and the last chunk.
    kNone,     ///< Neither, the body ends when the connection closes.
};

/// What the server answers to one request.
struct ScriptedReply {
    int status = 204;                                          ///< The status code.
    std::vector<std::pair<std::string, std::string>> headers;  ///< Added to the response.
    std::string body;                                          ///< The body.
    bool silent = false;                 ///< Reads the request and never answers, for timeouts.
    Framing framing = Framing::kLength;  ///< How the body is framed.
    /// Bytes that Content-Length promises beyond the body, so that the body is cut short.
    size_t missing_bytes = 0;
    bool keep_open =
        false;  ///< Does not close the connection after the reply, so the body never ends.
};

/// A small HTTP/1.1 server on 127.0.0.1 and the uloop, for tests of the HTTP client.
///
/// It records the requests, decodes a chunked body and answers each request with the next
/// scripted reply (the last one is repeated). Every response closes the connection. The Uloop
/// must exist while the server does.
class HttpTestServer {
  public:
    /// Listens on a free port, or returns why that failed.
    static std::expected<std::unique_ptr<HttpTestServer>, std::string> start();

    HttpTestServer(const HttpTestServer&) = delete;
    HttpTestServer& operator=(const HttpTestServer&) = delete;
    ~HttpTestServer();

    /// Returns the URL of @p path on the server, such as `http://127.0.0.1:41234/hook`.
    std::string url(const std::string& path = "/") const;

    /// Replaces the replies with @p replies.
    void script(std::vector<ScriptedReply> replies);

    /// Returns the requests received so far.
    const std::vector<ReceivedRequest>& requests() const { return requests_; }

  private:
    struct Connection;

    /// Takes over the listening socket @p fd.
    explicit HttpTestServer(int fd);

    /// Accepts the connections that wait.
    void accept();
    /// Reads from @p connection and answers a request that is complete.
    void serve(Connection& connection);

    int fd_;                                                ///< The listening socket.
    int port_ = 0;                                          ///< Its port.
    std::vector<ScriptedReply> replies_;                    ///< The script.
    size_t next_ = 0;                                       ///< Index of the next reply.
    std::vector<ReceivedRequest> requests_;                 ///< What was received.
    std::vector<std::unique_ptr<Connection>> connections_;  ///< Kept until the server ends.
    std::unique_ptr<UloopFd> watch_;                        ///< Watches fd_, declared last.
};

}  // namespace marmot::test
