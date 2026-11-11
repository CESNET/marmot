#include "email/ustream_transport.h"

extern "C" {
#include <libubox/uloop.h>
#include <libubox/ustream-ssl.h>
#include <libubox/ustream.h>
}

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>  // NOLINT(misc-include-cleaner)
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include "core/clock.h"
#include "email/smtp_session.h"
#include "openwrt/tls.h"

namespace marmot::email {

namespace {

using SteadyClock = std::chrono::steady_clock;

/// Returns the milliseconds until @p deadline for a wait, 0 if it has passed.
int millisecondsUntil(SteadyClock::time_point deadline) {
    const auto left =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - SteadyClock::now());
    return static_cast<int>(std::clamp<int64_t>(left.count(), 0, INT_MAX));
}

}  // namespace

/// The streams of the connection and what the callbacks of ustream leave in it.
struct UstreamTransport::Impl {
    /// Where the TLS session stands.
    enum class TlsState : uint8_t {
        kNone,         ///< There is none, or the handshake was not started.
        kHandshaking,  ///< The handshake runs.
        kReady,        ///< The session is valid for the name of the server.
        kBadCert,      ///< The certificate is not for the name of the server.
        kUntrusted,    ///< The library reported the certificate as not valid.
        kFailed,       ///< The handshake failed or the session broke.
    };

    /// The plain stream, with a way back to this object.
    struct Plain : ustream_fd {
        Impl* owner = nullptr;  ///< The transport that contains the stream.
    };
    /// The TLS stream, with a way back to this object.
    struct Secure : ustream_ssl {
        Impl* owner = nullptr;  ///< The transport that contains the stream.
    };

    /// Creates the state for a transport that trusts the CA files of @p glob.
    explicit Impl(std::string glob) : ca_glob(std::move(glob)) {
        plain.owner = this;
        secure.owner = this;
    }

    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;

    ~Impl() {
        // The TLS stream first, which lets go of the plain one.
        if (secure_added) {
            ustream_free(&secure.stream);
        }
        if (plain_added) {
            ustream_free(&plain.stream);
            close(plain.fd.fd);
        }
    }

    /// Returns the Impl of the plain stream @p s.
    static Impl& ofPlain(ustream* s) {
        // The ustream is the first member of the ustream_fd, which is the base of Plain.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        return *static_cast<Plain*>(reinterpret_cast<ustream_fd*>(s))->owner;
    }

    /// Returns the Impl of the TLS stream @p s.
    static Impl& ofSecure(ustream* s) {
        // The ustream is the first member of the ustream_ssl, which is the base of Secure.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        return *static_cast<Secure*>(reinterpret_cast<ustream_ssl*>(s))->owner;
    }

    /// Takes in what arrived on @p s.
    void take(ustream* s) {
        int length = 0;
        while (!overflow) {
            char* data = ustream_get_read_buf(s, &length);
            if (data == nullptr || length <= 0) {
                break;
            }
            if (inbuf.size() + static_cast<size_t>(length) > kMaxReplyBytes) {
                // Nothing is consumed from now on, so the stream holds what it holds and no more.
                overflow = true;
                break;
            }
            inbuf.append(data, static_cast<size_t>(length));
            ustream_consume(s, length);
        }
        wake();
    }

    /// Ends the pass of the loop that runs, so that waitFor() looks at what changed at once. The
    /// loop would otherwise wait the rest of its time for an event, because the callbacks of
    /// ustream run from timers that come before it waits.
    static void wake() { uloop_end(); }

    /// Notes that @p s ended or broke.
    void noteState(const ustream* s) {
        if (s->eof || s->write_error) {
            closed = true;
            wake();
        }
    }

    /// Callback: data arrived on the plain stream.
    static void onPlainRead(ustream* s, int /*bytes*/) { ofPlain(s).take(s); }
    /// Callback: the plain stream ended or broke.
    static void onPlainState(ustream* s) { ofPlain(s).noteState(s); }
    /// Callback: data arrived on the TLS stream.
    static void onSecureRead(ustream* s, int /*bytes*/) { ofSecure(s).take(s); }
    /// Callback: the TLS stream ended or broke.
    static void onSecureState(ustream* s) { ofSecure(s).noteState(s); }

    /// Callback: the handshake is through. ustream-ssl does not refuse a certificate that is not
    /// valid, so it is checked here: the library must not have reported a verify error, and the
    /// name must match. valid_cert is not read, because the mbedtls backend never sets it.
    static void onConnected(ustream_ssl* us) {
        Impl& self = *static_cast<Secure*>(us)->owner;
        if (!self.verify_failed && us->valid_cn) {
            self.tls_state = TlsState::kReady;
            wake();
            return;
        }
        self.tls_state = self.verify_failed ? TlsState::kUntrusted : TlsState::kBadCert;
        us->stream.eof = true;
        wake();
    }

    /// Callback: the certificate is not valid. Ending the stream keeps anything from being sent.
    static void onVerifyError(ustream_ssl* us, int /*error*/, const char* /*text*/) {
        Impl& self = *static_cast<Secure*>(us)->owner;
        self.verify_failed = true;
        self.tls_state = TlsState::kUntrusted;
        us->stream.eof = true;
        wake();
    }

    /// Callback: the handshake failed or the session broke. It arrives from a timer.
    static void onError(ustream_ssl* us, int /*error*/, const char* /*text*/) {
        Impl& self = *static_cast<Secure*>(us)->owner;
        if (self.tls_state != TlsState::kBadCert && self.tls_state != TlsState::kUntrusted) {
            self.tls_state = TlsState::kFailed;
        }
        self.closed = true;
        wake();
    }

    /// Runs the loop until @p done is true, the connection ends, the server sends more than a reply
    /// can have or @p deadline passes. Returns whether @p done is true.
    template <typename Done>
    bool waitFor(SteadyClock::time_point deadline, Done done) {
        while (!done()) {
            const int left = millisecondsUntil(deadline);
            if (left == 0 || closed || overflow) {
                return false;
            }
            // One pass of the loop, bounded by the wait.
            uloop_run_timeout(left);
        }
        return true;
    }

    /// Returns the bytes that wait to be written on the stream or the one under it.
    int pendingWrite() {
        return ustream_pending_data(active, true) +
               (secure_added ? ustream_pending_data(&plain.stream, true) : 0);
    }

    /// Writes what is queued, within @p deadline.
    std::expected<void, TransportError> flush(SteadyClock::time_point deadline) {
        const bool done = waitFor(deadline, [&] { return pendingWrite() == 0; });
        if (overflow) {
            return std::unexpected(TransportError::kOverflow);
        }
        if (done) {
            return {};
        }
        return std::unexpected(closed ? TransportError::kNetwork : TransportError::kTimeout);
    }

    /// Makes a non-blocking connection to the address @p info, within @p deadline. Returns the
    /// socket or -1.
    static int connectTo(const addrinfo& info, SteadyClock::time_point deadline) {
        const int sock = socket(info.ai_family, info.ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                                info.ai_protocol);
        if (sock < 0) {
            return -1;
        }
        if (::connect(sock, info.ai_addr, info.ai_addrlen) != 0 && errno != EINPROGRESS) {
            close(sock);
            return -1;
        }
        // NOLINTNEXTLINE(misc-include-cleaner)
        pollfd waiting{.fd = sock, .events = POLLOUT, .revents = 0};
        // NOLINTNEXTLINE(misc-include-cleaner)
        const bool ready = poll(&waiting, 1, millisecondsUntil(deadline)) == 1;
        int error = 0;
        socklen_t size = sizeof(error);
        // NOLINTNEXTLINE(misc-include-cleaner)
        if (!ready || getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error != 0) {
            close(sock);
            return -1;
        }
        return sock;
    }

    /// Connects to @p name and @p port within @p deadline. Returns the socket or -1.
    static int connectToHost(const std::string& name, uint16_t port,
                             SteadyClock::time_point deadline) {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* found = nullptr;
        if (getaddrinfo(name.c_str(), std::to_string(port).c_str(), &hints, &found) != 0) {
            return -1;
        }
        int sock = -1;
        for (const addrinfo* info = found; info != nullptr && sock < 0; info = info->ai_next) {
            sock = connectTo(*info, deadline);
        }
        freeaddrinfo(found);
        return sock;
    }

    /// Runs the TLS handshake on the plain stream within @p deadline.
    std::expected<void, TransportError> handshake(SteadyClock::time_point deadline) {
        if (!tls) {
            tls = std::make_unique<Tls>(ca_glob);
        }
        if (!tls->error().empty()) {
            return std::unexpected(tls->context() == nullptr ? TransportError::kTlsUnavailable
                                                             : TransportError::kNoCertificates);
        }
        tls_state = TlsState::kHandshaking;
        secure.notify_connected = &Impl::onConnected;
        secure.notify_error = &Impl::onError;
        secure.notify_verify_error = &Impl::onVerifyError;
        // The name for SNI is read when the stream is initialized.
        secure.server_name = host.c_str();
        if (tls->ops()->init(&secure, &plain.stream, tls->context(), false) != 0) {
            tls_state = TlsState::kFailed;
            return std::unexpected(TransportError::kTlsHandshake);
        }
        secure_added = true;
        // The name that the certificate is compared with needs the session of the stream.
        tls->ops()->set_peer_cn(&secure, host.c_str());
        // The initialization took over the callbacks of the plain stream, so the reader goes to
        // the TLS stream.
        secure.stream.notify_read = &Impl::onSecureRead;
        secure.stream.notify_state = &Impl::onSecureState;
        active = &secure.stream;
        waitFor(deadline, [&] { return tls_state != TlsState::kHandshaking; });
        if (overflow) {
            return std::unexpected(TransportError::kOverflow);
        }
        switch (tls_state) {
            case TlsState::kReady:
                return {};
            case TlsState::kBadCert:
                return std::unexpected(TransportError::kCertificate);
            case TlsState::kUntrusted:
                return std::unexpected(TransportError::kUntrusted);
            case TlsState::kHandshaking:
                return std::unexpected(closed ? TransportError::kTlsHandshake
                                              : TransportError::kTimeout);
            case TlsState::kNone:
            case TlsState::kFailed:
                return std::unexpected(TransportError::kTlsHandshake);
        }
        std::unreachable();
    }

    std::string ca_glob;         ///< The CA files to trust.
    std::unique_ptr<Tls> tls;    ///< The context, made when TLS is first needed.
    std::string host;            ///< The name of the server, which the certificate is for.
    Plain plain{};               ///< The stream of the socket.
    bool plain_added = false;    ///< Whether the plain stream is initialized.
    Secure secure{};             ///< The stream of the TLS session.
    bool secure_added = false;   ///< Whether the TLS stream is initialized.
    ustream* active = nullptr;   ///< The stream that is read and written.
    std::string inbuf;           ///< What was read and is not taken yet.
    bool verify_failed = false;  ///< The library reported a certificate that is not valid.
    bool overflow = false;       ///< The server sent more than a reply can have.
    bool closed = false;         ///< The connection ended or broke.
    TlsState tls_state = TlsState::kNone;  ///< Where the TLS session stands.
};

UstreamTransport::UstreamTransport(std::string ca_glob)
    : impl_(std::make_unique<Impl>(std::move(ca_glob))) {}

UstreamTransport::~UstreamTransport() = default;

std::expected<void, TransportError> UstreamTransport::connect(const std::string& host,
                                                              uint16_t port, bool tls,
                                                              Duration timeout) {
    Impl& self = *impl_;
    const auto deadline = SteadyClock::now() + timeout;
    const int sock = Impl::connectToHost(host, port, deadline);
    if (sock < 0) {
        return std::unexpected(TransportError::kConnect);
    }
    self.host = host;
    ustream_fd_init(&self.plain, sock);
    self.plain_added = true;
    self.plain.stream.notify_read = &Impl::onPlainRead;
    self.plain.stream.notify_state = &Impl::onPlainState;
    self.active = &self.plain.stream;
    return tls ? self.handshake(deadline) : std::expected<void, TransportError>();
}

std::expected<std::string, TransportError> UstreamTransport::read(Duration timeout) {
    Impl& self = *impl_;
    const auto deadline = SteadyClock::now() + timeout;
    // Data that came before the end of the connection is still handed out.
    self.waitFor(deadline, [&] { return !self.inbuf.empty() || self.overflow; });
    if (self.overflow) {
        return std::unexpected(TransportError::kOverflow);
    }
    if (!self.inbuf.empty()) {
        return std::exchange(self.inbuf, std::string());
    }
    return std::unexpected(self.closed ? TransportError::kClosed : TransportError::kTimeout);
}

std::expected<void, TransportError> UstreamTransport::write(std::string_view data,
                                                            Duration timeout) {
    Impl& self = *impl_;
    if (self.overflow) {
        return std::unexpected(TransportError::kOverflow);
    }
    if (self.closed || self.tls_state == Impl::TlsState::kBadCert ||
        self.tls_state == Impl::TlsState::kUntrusted || self.tls_state == Impl::TlsState::kFailed) {
        return std::unexpected(TransportError::kNetwork);
    }
    const int size = static_cast<int>(data.size());
    // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
    if (ustream_write(self.active, data.data(), size, false) != size) {
        return std::unexpected(TransportError::kNetwork);
    }
    return self.flush(SteadyClock::now() + timeout);
}

std::expected<void, TransportError> UstreamTransport::startTls(const std::string& host,
                                                               Duration timeout) {
    Impl& self = *impl_;
    const auto deadline = SteadyClock::now() + timeout;
    if (const auto flushed = self.flush(deadline); !flushed) {
        return flushed;
    }
    // Plain data that is still unread would be taken for TLS data afterwards.
    if (!self.inbuf.empty() || ustream_pending_data(&self.plain.stream, false) != 0) {
        return std::unexpected(TransportError::kUnexpectedData);
    }
    self.host = host;
    return self.handshake(deadline);
}

std::expected<std::string, TransportError> UstreamTransport::localAddress() {
    sockaddr_storage address{};
    socklen_t size = sizeof(address);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    if (getsockname(impl_->plain.fd.fd, reinterpret_cast<sockaddr*>(&address), &size) != 0) {
        return std::unexpected(TransportError::kNetwork);
    }
    std::array<char, INET6_ADDRSTRLEN> text{};
    if (address.ss_family == AF_INET) {
        const auto& v4 = reinterpret_cast<const sockaddr_in&>(address);  // NOLINT
        if (inet_ntop(AF_INET, &v4.sin_addr, text.data(), text.size()) != nullptr) {
            return "[" + std::string(text.data()) + "]";
        }
    } else if (address.ss_family == AF_INET6) {
        const auto& v6 = reinterpret_cast<const sockaddr_in6&>(address);  // NOLINT
        if (inet_ntop(AF_INET6, &v6.sin6_addr, text.data(), text.size()) != nullptr) {
            return "[IPv6:" + std::string(text.data()) + "]";
        }
    }
    return std::unexpected(TransportError::kNetwork);
}

}  // namespace marmot::email
