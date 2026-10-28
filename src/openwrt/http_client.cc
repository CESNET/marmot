#include "openwrt/http_client.h"

extern "C" {
#include <libubox/blob.h>
#include <libubox/blobmsg.h>
#include <libubox/uclient.h>
#include <libubox/uloop.h>
#include <libubox/ustream-ssl.h>
}

#include <glob.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/clock.h"

namespace marmot {

HttpRequest::~HttpRequest() = default;

HttpTransport::~HttpTransport() = default;

/// The TLS context of libustream-ssl, or the reason why there is none.
///
/// It is created once by the first https request. A failed setup is kept as long as the client
/// lives, so the library or the certificates have to be there before then. The helper process of
/// the daemon has a client of its own for each request, which sees them as soon as they exist.
struct HttpClient::Tls {
    Tls() {
        ctx = uclient_new_ssl_context(&ops);
        if (ctx == nullptr) {
            error = "https is not available, libustream-ssl is missing";
            return;
        }
        glob_t found{};
        if (glob("/etc/ssl/certs/*.crt", 0, nullptr, &found) == 0) {
            for (size_t i = 0; i < found.gl_pathc; ++i) {
                if (ops->context_add_ca_crt_file(ctx, found.gl_pathv[i]) == 0) {
                    ++certificate_files;
                }
            }
        }
        globfree(&found);
        if (certificate_files == 0) {
            error = "https is not available, there are no trusted CA certificates";
        }
    }

    Tls(const Tls&) = delete;
    Tls& operator=(const Tls&) = delete;

    ~Tls() {
        if (ctx != nullptr) {
            ops->context_free(ctx);
        }
    }

    const struct ustream_ssl_ops* ops = nullptr;  ///< Functions of the library.
    ustream_ssl_ctx* ctx = nullptr;  ///< Shared by the requests, null without the library.
    size_t certificate_files = 0;    ///< How many files of CA certificates were loaded.
    std::string error;               ///< Why https cannot be used, empty if it can.
};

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

/// Converts @p duration to the milliseconds of libuclient, at least 1.
int milliseconds(Duration duration) {
    const auto ms = std::chrono::ceil<std::chrono::milliseconds>(duration).count();
    return static_cast<int>(std::clamp<int64_t>(ms, 1, INT_MAX));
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
        uloop_timeout_cancel(&deferred_);
        if (client_ != nullptr) {
            // The client may call back until it is freed, which release() can defer.
            client_->priv = nullptr;
            release(client_);
        }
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
        uclient_set_timeout(client_, milliseconds(timeout));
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
        uclient_http_set_request_type(client_, "POST");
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
        HttpTransport::Callback callback = std::move(callback_);
        callback(std::move(result));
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
            request->drain(client);
        }
    }

    /// The response is complete.
    static void onDataEof(uclient* client) {
        const InCallback in;
        UclientRequest* request = of(client);
        if (request == nullptr) {
            return;
        }
        request->drain(client);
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
};

}  // namespace

HttpClient::HttpClient(Duration timeout) : timeout_(timeout) {}

HttpClient::~HttpClient() = default;

std::unique_ptr<HttpRequest> HttpClient::post(const std::string& url,
                                              const std::vector<HttpHeader>& headers,
                                              std::string body, Callback callback) {
    auto request = std::make_unique<UclientRequest>(std::move(callback));
    if (url.starts_with("https:") && !tls_) {
        tls_ = std::make_unique<Tls>();
    }
    if (tls_ && tls_->error.empty()) {
        request->start(url, headers, body, timeout_, tls_->ops, tls_->ctx, "");
    } else {
        request->start(url, headers, body, timeout_, nullptr, nullptr, tls_ ? tls_->error : "");
    }
    return request;
}

}  // namespace marmot
