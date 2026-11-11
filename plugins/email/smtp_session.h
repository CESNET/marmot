#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include "core/clock.h"
#include "email/smtp_timeouts.h"

namespace marmot::email {

/// Why the transport of a conversation failed.
enum class TransportError : uint8_t {
    kConnect,         ///< The name was not found or the connection was not made in time.
    kTimeout,         ///< Nothing came in time.
    kClosed,          ///< The server closed the connection.
    kNetwork,         ///< Another error of the connection.
    kTlsUnavailable,  ///< There is no TLS library (libustream-ssl).
    kNoCertificates,  ///< There is no trusted CA certificate.
    kTlsHandshake,    ///< The TLS handshake failed.
    kCertificate,     ///< The certificate is valid but not for the name of the server.
    kUntrusted,       ///< The certificate is not trusted, or has expired or been revoked.
    kUnexpectedData,  ///< The server sent more than its reply before the TLS handshake.
    kOverflow,        ///< The server sent more than the largest reply that is accepted.
};

/// The longest line of a reply in bytes, without its line end.
inline constexpr size_t kMaxReplyLine = 1000;
/// The most lines of a reply.
inline constexpr size_t kMaxReplyLines = 100;
/// The most bytes that the lines of a reply can have in all, with their line ends.
inline constexpr size_t kMaxReplyBytes = kMaxReplyLines * (kMaxReplyLine + 2);

/// The connection to the server, as far as the conversation needs it. A seam, so that the logic
/// of the conversation is tested with a script. The real one is UstreamTransport.
class SmtpTransport {
  public:
    SmtpTransport(const SmtpTransport&) = delete;
    SmtpTransport& operator=(const SmtpTransport&) = delete;
    virtual ~SmtpTransport();

    /// Connects to @p host and @p port within @p timeout, and for @p tls also runs the TLS
    /// handshake, which must validate the certificate for @p host.
    virtual std::expected<void, TransportError> connect(const std::string& host, uint16_t port,
                                                        bool tls, Duration timeout) = 0;

    /// Returns what came in, at least a byte, waiting at most @p timeout. What is waiting to be
    /// taken never holds more than kMaxReplyBytes, a server that sends more fails with
    /// kOverflow.
    virtual std::expected<std::string, TransportError> read(Duration timeout) = 0;

    /// Sends @p data and returns when it is written, at most after @p timeout. It fails with
    /// kOverflow once the server has sent more than a reply can have, as read() does.
    virtual std::expected<void, TransportError> write(std::string_view data, Duration timeout) = 0;

    /// Runs the TLS handshake on the connection, within @p timeout, which must validate the
    /// certificate for @p host. Fails with kUnexpectedData if the server sent more than it was
    /// asked for, because that would be read as if the TLS session had sent it.
    virtual std::expected<void, TransportError> startTls(const std::string& host,
                                                         Duration timeout) = 0;

    /// Returns the local address of the connection as the address literal that EHLO takes (RFC
    /// 5321): `[192.0.2.1]` or `[IPv6:2001:db8::1]`. It is called after connect().
    virtual std::expected<std::string, TransportError> localAddress() = 0;

  protected:
    SmtpTransport() = default;
};

/// What to send, and where.
struct SmtpRequest {
    std::string server;           ///< The host name of the server.
    uint16_t port = 587;          ///< Its port.
    bool implicit_tls = false;    ///< TLS from the start, else STARTTLS.
    std::string username;         ///< For AUTH PLAIN.
    std::string password;         ///< For AUTH PLAIN, never in an error or a log.
    std::string from;             ///< The address of the sender.
    std::vector<std::string> to;  ///< The addresses of the recipients.
    std::string message;          ///< The message with CRLF line ends, headers included.
};

/// How a conversation ended.
struct SmtpResult {
    /// What the caller does next.
    enum class Outcome : uint8_t {
        kDelivered,  ///< The server accepted the message.
        kRetry,      ///< A failure that may pass.
        kDropped,    ///< A failure that a retry does not fix.
    };

    Outcome outcome = Outcome::kDelivered;  ///< How it ended.
    /// Why it failed, made from the step and the code of the reply and never from the text of the
    /// server. It holds neither the user name nor the password.
    std::string error;
};

/// Returns @p message with a dot added to every line that starts with one, which is how SMTP keeps
/// a line of the message from ending it. The lines end with CRLF.
std::string dotStuffed(std::string_view message);

/// Sends one message to a server, step by step: the greeting, EHLO, STARTTLS where the connection
/// is not encrypted yet, AUTH PLAIN, MAIL FROM, RCPT TO, DATA and the message.
///
/// A message is delivered when the server accepts it after the line with the single dot. A
/// connection that fails before the answer to it ends in a retry, so the message may arrive twice.
/// A 4xx reply, a network error, a timeout and a failed TLS session are retries, a 5xx reply and a
/// server without STARTTLS or AUTH PLAIN are drops. No credentials are sent before the TLS session
/// is valid. The errors are made from the step and the code and never copy what the server said.
class SmtpSession {
  public:
    /// Uses @p transport, which is connected by run(), with the waits @p timeouts.
    explicit SmtpSession(SmtpTransport& transport, SmtpTimeouts timeouts = {});

    /// Runs the conversation for @p request and returns how it ended.
    SmtpResult run(const SmtpRequest& request);

  private:
    SmtpTransport& transport_;  ///< The connection.
    SmtpTimeouts timeouts_;     ///< The waits.
};

}  // namespace marmot::email
