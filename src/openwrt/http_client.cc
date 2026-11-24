#include "openwrt/http_client.h"

#include <fcntl.h>
#include <unistd.h>

extern "C" {
#include <libubox/blob.h>
#include <libubox/blobmsg.h>
#include <libubox/uclient.h>
#include <libubox/uloop.h>
#include <libubox/ustream-ssl.h>
}

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "openwrt/file.h"
#include "openwrt/tls.h"
#include "openwrt/uloop.h"

namespace marmot {

HttpRequest::~HttpRequest() = default;

HttpTransport::~HttpTransport() = default;

std::optional<Duration> retryAfter(const HttpResponse& response) {
    // The longest wait that is converted, so that no value can overflow the conversion.
    constexpr double kMaxSeconds = 86400.0;
    char* end = nullptr;
    const double seconds = std::strtod(response.retry_after.c_str(), &end);
    if (end == response.retry_after.c_str() || !(seconds > 0.0)) {
        return std::nullopt;
    }
    return std::chrono::ceil<Duration>(
        std::chrono::duration<double>(std::min(seconds, kMaxSeconds)));
}

namespace {

/// How many callbacks of libuclient are running, to free the client later if one of them ends a
/// request.
int g_callback_depth = 0;  // NOLINT(readability-identifier-naming)

/// Counts a running callback of libuclient or of the deferred step.
struct InCallback {
    InCallback() { ++g_callback_depth; }
    ~InCallback() { --g_callback_depth; }
    InCallback(const InCallback&) = delete;
    InCallback& operator=(const InCallback&) = delete;
};

/// Frees a uclient in a timer of its own, when it is done with the callback that ended it.
struct Reaper : uloop_timeout {
    /// Starts with a timer that is not armed.
    Reaper() : uloop_timeout{} {}

    /// Frees the client and this struct.
    static void run(uloop_timeout* timer) {
        std::unique_ptr<Reaper> self(static_cast<Reaper*>(timer));
        uclient_free(self->client);
    }

    uclient* client = nullptr;  ///< Freed when the timer fires.
};

/// Frees @p client now, or when the running callback of libuclient has returned.
void release(uclient* client) {
    if (g_callback_depth == 0) {
        uclient_free(client);
        return;
    }
    Reaper* reaper = std::make_unique<Reaper>().release();
    reaper->cb = &Reaper::run;
    reaper->client = client;
    uloop_timeout_set(reaper, 1);
}

/// A request that libuclient runs.
class UclientRequest final : public HttpRequest {
  public:
    /// Creates a request that reports to @p callback.
    explicit UclientRequest(HttpTransport::Callback callback) : callback_(std::move(callback)) {
        deferred_.cb = &UclientRequest::onDeferred;
        deferred_.owner = this;
    }

    UclientRequest(const UclientRequest&) = delete;
    UclientRequest& operator=(const UclientRequest&) = delete;

    ~UclientRequest() override {
        closeFile();
        uloop_timeout_cancel(&deferred_);
        if (client_ != nullptr) {
            // The client may call back until it is freed, which release() can defer.
            client_->priv = nullptr;
            release(client_);
        }
    }

    /// Makes the request a GET that writes the body to the new file @p path, which holds at most
    /// @p max_bytes. Call it before start().
    void setDownload(std::string path, uint64_t max_bytes) {
        path_ = std::move(path);
        max_bytes_ = max_bytes;
    }

    /// Sends the request. A failure is reported by the callback later, never from here.
    void start(const std::string& url, const std::vector<HttpHeader>& headers,
               const std::string& body, Duration timeout, const struct ustream_ssl_ops* ssl_ops,
               ustream_ssl_ctx* ssl_ctx, const std::string& tls_error) {
        client_ = uclient_new(url.c_str(), nullptr, &kCallbacks);
        if (client_ == nullptr) {
            fail("unsupported URL");
            return;
        }
        client_->priv = this;
        uclient_set_timeout(client_, uloopMilliseconds(timeout, 1));
        if (url.starts_with("https:")) {
            if (ssl_ctx == nullptr) {
                fail(tls_error);
                return;
            }
            uclient_http_set_ssl_ctx(client_, ssl_ops, ssl_ctx, true);
        }
        // This resolves and connects before it returns.
        if (const int code = uclient_connect(client_); code != 0) {
            fail(std::string("cannot connect: ") + uclient_strerror(static_cast<unsigned>(code)));
            return;
        }
        uclient_http_set_request_type(client_, path_.empty() ? "POST" : "GET");
        uclient_http_reset_headers(client_);
        for (const auto& [name, value] : headers) {
            uclient_http_set_header(client_, name.c_str(), value.c_str());
        }
        if (!body.empty()) {
            uclient_write(client_, body.data(), static_cast<int>(body.size()));
        }
        if (uclient_request(client_) != 0) {
            fail("cannot send the request");
        }
    }

  private:
    /// The deferred step, which reports a failure that was found while starting.
    struct Deferred : uloop_timeout {
        /// Starts with a timer that is not armed.
        Deferred() : uloop_timeout{} {}

        UclientRequest* owner = nullptr;  ///< The request that contains this timer.
    };

    /// Reports the failure @p text on the next turn of the loop.
    void fail(std::string text) {
        error_ = std::move(text);
        uloop_timeout_set(&deferred_, 0);
    }

    /// Reports the failure.
    static void onDeferred(uloop_timeout* timer) {
        const InCallback in;
        UclientRequest& self = *static_cast<Deferred*>(timer)->owner;
        self.finish(std::unexpected(self.error_));
    }

    /// Calls the callback, once. The request may be destroyed by it.
    void finish(HttpResult result) {
        if (finished_) {
            return;
        }
        finished_ = true;
        closeFile();
        HttpTransport::Callback callback = std::move(callback_);
        callback(std::move(result));
    }

    /// Closes the file of a download, if it is open.
    void closeFile() {
        if (file_ >= 0) {
            close(file_);
            file_ = -1;
        }
    }

    /// Returns the request of @p client, or null if the request is gone and the client waits to
    /// be freed.
    static UclientRequest* of(uclient* client) {
        return static_cast<UclientRequest*>(client->priv);
    }

    /// Takes the status and the `retry-after` header.
    static void onHeaderDone(uclient* client) {
        const InCallback in;
        UclientRequest* request = of(client);
        if (request == nullptr) {
            return;
        }
        UclientRequest& self = *request;
        self.response_.status = client->status_code;
        blob_attr* attr = nullptr;
        size_t remaining = 0;
        blobmsg_for_each_attr(attr, client->meta, remaining) {
            if (blobmsg_type(attr) == BLOBMSG_TYPE_STRING &&
                std::string_view(blobmsg_name(attr)) == "retry-after") {
                self.response_.retry_after = blobmsg_get_string(attr);
                break;
            }
        }
        if (self.path_.empty()) {
            return;
        }
        // The body of a download is read for a 200 only.
        if (client->status_code != 200) {
            self.finish(std::move(self.response_));
            return;
        }
        self.file_ = open(self.path_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (self.file_ < 0) {
            self.finish(std::unexpected("cannot create the file: " +
                                        std::error_code(errno, std::generic_category()).message()));
        }
    }

    /// Writes the body that arrived to the file of a download. Returns false once the request has
    /// ended, which may have destroyed it, so that the caller must not touch it then.
    bool save(uclient* client) {
        std::array<char, 4096> buffer{};
        int count = 0;
        while (!finished_ && file_ >= 0 &&
               (count = uclient_read(client, buffer.data(), static_cast<int>(buffer.size()))) > 0) {
            if (static_cast<uint64_t>(count) > max_bytes_ - written_) {
                response_.too_large = true;
                finish(std::move(response_));
                return false;
            }
            if (!writeAll(file_, std::string_view(buffer.data(), static_cast<size_t>(count)))) {
                finish(std::unexpected("cannot write the file"));
                return false;
            }
            written_ += static_cast<uint64_t>(count);
        }
        return !finished_;
    }

    /// Keeps the start of the body and drops the rest.
    void drain(uclient* client) {
        std::array<char, 1024> buffer{};
        int count = 0;
        while ((count = uclient_read(client, buffer.data(), static_cast<int>(buffer.size()))) > 0) {
            const size_t room = HttpClient::kMaxBodyBytes -
                                std::min(response_.body.size(), HttpClient::kMaxBodyBytes);
            response_.body.append(buffer.data(), std::min(static_cast<size_t>(count), room));
        }
    }

    /// Reads the body that arrived.
    static void onDataRead(uclient* client) {
        const InCallback in;
        if (UclientRequest* request = of(client)) {
            if (request->path_.empty()) {
                request->drain(client);
            } else {
                request->save(client);
            }
        }
    }

    /// The response is complete.
    static void onDataEof(uclient* client) {
        const InCallback in;
        UclientRequest* request = of(client);
        if (request == nullptr) {
            return;
        }
        if (request->path_.empty()) {
            request->drain(client);
            request->finish(std::move(request->response_));
            return;
        }
        if (!request->save(client)) {
            return;
        }
        // libuclient also ends a body that the server cut short, but then it does not set this,
        // unless the body is chunked and cut inside a chunk. A TLS error is the other sign of a
        // body that is not whole.
        if (!client->data_eof || !request->tls_message_.empty()) {
            request->finish(std::unexpected("the response is incomplete"));
            return;
        }
        request->finish(std::move(request->response_));
    }

    /// The request failed.
    static void onError(uclient* client, int code) {
        const InCallback in;
        UclientRequest* request = of(client);
        if (request == nullptr) {
            return;
        }
        std::string text = uclient_strerror(static_cast<unsigned>(code));
        if (!request->tls_message_.empty()) {
            text += ": " + request->tls_message_;
        }
        request->finish(std::unexpected(std::move(text)));
    }

    /// Keeps the text that the TLS library gives about a failure.
    static void onLog(uclient* client, uclient_log_type /*type*/, const char* message) {
        if (UclientRequest* request = of(client)) {
            request->tls_message_ = message;
        }
    }

    /// The callbacks of libuclient.
    static constexpr uclient_cb kCallbacks = {.data_read = &UclientRequest::onDataRead,
                                              .data_sent = nullptr,
                                              .data_eof = &UclientRequest::onDataEof,
                                              .header_done = &UclientRequest::onHeaderDone,
                                              .error = &UclientRequest::onError,
                                              .log_msg = &UclientRequest::onLog};

    HttpTransport::Callback callback_;  ///< Receives the end, until it is called.
    uclient* client_ = nullptr;         ///< The libuclient object, freed with the request.
    Deferred deferred_;                 ///< Reports a failure of start().
    std::string error_;                 ///< The failure that deferred_ reports.
    std::string tls_message_;           ///< What the TLS library said about the failure.
    HttpResponse response_;             ///< What was read so far.
    bool finished_ = false;             ///< Whether the callback was called.
    std::string path_;                  ///< The file of a download, empty for a POST.
    uint64_t max_bytes_ = 0;            ///< The most bytes of the body of a download.
    uint64_t written_ = 0;              ///< The bytes of the body that are in the file.
    int file_ = -1;                     ///< The open file of a download, or -1.
};

/// Starts @p request, with the TLS context in @p tls, which an https URL creates.
void begin(UclientRequest& request, const std::string& url, const std::vector<HttpHeader>& headers,
           const std::string& body, Duration timeout, std::unique_ptr<Tls>& tls) {
    if (url.starts_with("https:") && !tls) {
        tls = std::make_unique<Tls>();
    }
    if (tls && tls->error().empty()) {
        request.start(url, headers, body, timeout, tls->ops(), tls->context(), "");
    } else {
        request.start(url, headers, body, timeout, nullptr, nullptr, tls ? tls->error() : "");
    }
}

}  // namespace

HttpClient::HttpClient(Duration timeout) : timeout_(timeout) {}

HttpClient::~HttpClient() = default;

std::unique_ptr<HttpRequest> HttpClient::post(const std::string& url,
                                              const std::vector<HttpHeader>& headers,
                                              std::string body, Callback callback) {
    auto request = std::make_unique<UclientRequest>(std::move(callback));
    begin(*request, url, headers, body, timeout_, tls_);
    return request;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::unique_ptr<HttpRequest> HttpClient::download(const std::string& url, const std::string& path,
                                                  uint64_t max_bytes, Callback callback) {
    auto request = std::make_unique<UclientRequest>(std::move(callback));
    request->setDownload(path, max_bytes);
    begin(*request, url, {}, "", timeout_, tls_);
    return request;
}

}  // namespace marmot
