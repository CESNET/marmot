#include "tests/support/http_test_server.h"

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <format>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "openwrt/uloop.h"

namespace marmot::test {

namespace {

/// Returns @p text in lower case.
std::string lower(std::string text) {
    std::ranges::transform(text, text.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
}

/// Returns the text of the status code @p status.
const char* reason(int status) {
    switch (status) {
        case 200:
            return "OK";
        case 204:
            return "No Content";
        case 206:
            return "Partial Content";
        case 301:
            return "Moved Permanently";
        case 404:
            return "Not Found";
        case 429:
            return "Too Many Requests";
        case 500:
            return "Internal Server Error";
        default:
            return "Status";
    }
}

/// The most bytes of a chunk that the server sends.
constexpr size_t kChunkBytes = 1024;

/// Decodes the chunked body at the start of @p data.
/// @return True if the body is complete, with the decoded bytes in @p body.
bool decodeChunked(const std::string& data, std::string& body) {
    size_t at = 0;
    while (true) {
        const size_t line_end = data.find("\r\n", at);
        if (line_end == std::string::npos) {
            return false;
        }
        const size_t size = std::strtoul(data.substr(at, line_end - at).c_str(), nullptr, 16);
        at = line_end + 2;
        if (size == 0) {
            return data.find("\r\n", at) != std::string::npos;
        }
        if (data.size() < at + size + 2) {
            return false;
        }
        body.append(data, at, size);
        at += size + 2;
    }
}

/// Returns the bytes that the server sends for @p reply.
std::string responseOf(const ScriptedReply& reply) {
    std::string response = "HTTP/1.1 " + std::to_string(reply.status) + " " + reason(reply.status) +
                           "\r\nConnection: close\r\n";
    if (reply.framing == Framing::kLength) {
        response +=
            "Content-Length: " + std::to_string(reply.body.size() + reply.missing_bytes) + "\r\n";
    } else if (reply.framing == Framing::kChunked) {
        response += "Transfer-Encoding: chunked\r\n";
    }
    for (const auto& [name, value] : reply.headers) {
        response.append(name).append(": ").append(value).append("\r\n");
    }
    response += "\r\n";
    if (reply.framing == Framing::kChunked) {
        for (size_t at = 0; at < reply.body.size(); at += kChunkBytes) {
            const std::string chunk = reply.body.substr(at, kChunkBytes);
            response += std::format("{:x}\r\n", chunk.size()) + chunk + "\r\n";
        }
        response += "0\r\n\r\n";
    } else {
        response += reply.body;
    }
    return response;
}

}  // namespace

std::string ReceivedRequest::header(const std::string& name) const {
    for (const auto& [key, value] : headers) {
        if (key == name) {
            return value;
        }
    }
    return "";
}

/// One accepted connection.
struct HttpTestServer::Connection {
    int fd = -1;                     ///< The socket, closed by the destructor.
    std::string received;            ///< What was read so far.
    bool answered = false;           ///< Whether the request was handled.
    std::unique_ptr<UloopFd> watch;  ///< Watches fd.

    Connection() = default;
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    ~Connection() {
        watch.reset();
        if (fd >= 0) {
            close(fd);
        }
    }
};

std::expected<std::unique_ptr<HttpTestServer>, std::string> HttpTestServer::start() {
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return std::unexpected("cannot open a socket");
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(address);
    if (bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
        listen(fd, 8) != 0 ||
        getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
        close(fd);
        return std::unexpected("cannot listen on the loopback address");
    }
    std::unique_ptr<HttpTestServer> server(new HttpTestServer(fd));
    server->port_ = ntohs(address.sin_port);
    auto watch = UloopFd::add(fd, [raw = server.get()] { raw->accept(); });
    if (!watch) {
        return std::unexpected(watch.error());
    }
    server->watch_ = std::move(*watch);
    return server;
}

HttpTestServer::HttpTestServer(int fd) : fd_(fd) { replies_.push_back(ScriptedReply{}); }

HttpTestServer::~HttpTestServer() {
    watch_.reset();
    connections_.clear();
    close(fd_);
}

std::string HttpTestServer::url(const std::string& path) const {
    return "http://127.0.0.1:" + std::to_string(port_) + path;
}

void HttpTestServer::script(std::vector<ScriptedReply> replies) {
    replies_ = std::move(replies);
    next_ = 0;
}

void HttpTestServer::accept() {
    while (true) {
        const int fd = accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd < 0) {
            return;
        }
        auto connection = std::make_unique<Connection>();
        connection->fd = fd;
        Connection* raw = connection.get();
        auto watch = UloopFd::add(fd, [this, raw] { serve(*raw); });
        if (!watch) {
            return;
        }
        connection->watch = std::move(*watch);
        connections_.push_back(std::move(connection));
    }
}

void HttpTestServer::serve(Connection& connection) {
    std::array<char, 4096> buffer{};
    while (true) {
        const ssize_t count = recv(connection.fd, buffer.data(), buffer.size(), 0);
        if (count <= 0) {
            break;
        }
        connection.received.append(buffer.data(), static_cast<size_t>(count));
    }
    const size_t head_end = connection.received.find("\r\n\r\n");
    if (connection.answered || head_end == std::string::npos) {
        return;
    }
    ReceivedRequest request;
    const std::string head = connection.received.substr(0, head_end);
    size_t line_end = head.find("\r\n");
    const std::string first = head.substr(0, line_end);
    const size_t space = first.find(' ');
    request.method = first.substr(0, space);
    request.path = first.substr(space + 1, first.find(' ', space + 1) - space - 1);
    while (line_end != std::string::npos) {
        const size_t begin = line_end + 2;
        line_end = head.find("\r\n", begin);
        const std::string line = head.substr(begin, line_end - begin);
        const size_t colon = line.find(':');
        if (colon != std::string::npos) {
            size_t value = colon + 1;
            while (value < line.size() && line[value] == ' ') {
                ++value;
            }
            request.headers.emplace_back(lower(line.substr(0, colon)), line.substr(value));
        }
    }
    const std::string rest = connection.received.substr(head_end + 4);
    if (request.header("transfer-encoding") == "chunked") {
        if (!decodeChunked(rest, request.body)) {
            return;
        }
    } else {
        const size_t length = std::strtoul(request.header("content-length").c_str(), nullptr, 10);
        if (rest.size() < length) {
            return;
        }
        request.body = rest.substr(0, length);
    }
    connection.answered = true;
    requests_.push_back(std::move(request));

    const ScriptedReply& reply = replies_[std::min(next_, replies_.size() - 1)];
    ++next_;
    if (reply.silent) {
        return;
    }
    const std::string response = responseOf(reply);
    static_cast<void>(send(connection.fd, response.data(), response.size(), MSG_NOSIGNAL));
    if (!reply.keep_open) {
        shutdown(connection.fd, SHUT_WR);
    }
}

}  // namespace marmot::test
