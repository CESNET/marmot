#include "email/smtp_session.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <expected>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "email/base64.h"
#include "email/smtp_timeouts.h"

namespace marmot::email {

SmtpTransport::~SmtpTransport() = default;

namespace {

using Outcome = SmtpResult::Outcome;

/// One reply of the server.
struct Reply {
    int code = 0;                   ///< The three digit code.
    std::vector<std::string> text;  ///< The text of each line, after the code.
};

/// A step that failed, or the reply of the one that went well.
template <typename T>
using Step = std::expected<T, SmtpResult>;

/// Returns the failure @p outcome with the error @p error.
std::unexpected<SmtpResult> failure(Outcome outcome, std::string error) {
    return std::unexpected(SmtpResult{.outcome = outcome, .error = std::move(error)});
}

/// Returns the failure for a transport that failed with @p error. It is always a retry.
std::unexpected<SmtpResult> failureOf(TransportError error) {
    switch (error) {
        case TransportError::kConnect:
            return failure(Outcome::kRetry, "cannot connect to the SMTP server");
        case TransportError::kTimeout:
            return failure(Outcome::kRetry, "the SMTP server did not answer in time");
        case TransportError::kClosed:
            return failure(Outcome::kRetry, "the SMTP server closed the connection");
        case TransportError::kNetwork:
            return failure(Outcome::kRetry, "network error while talking to the SMTP server");
        case TransportError::kTlsUnavailable:
            return failure(Outcome::kRetry, "TLS is not available, libustream-ssl is missing");
        case TransportError::kNoCertificates:
            return failure(Outcome::kRetry,
                           "TLS is not available, there are no trusted CA certificates");
        case TransportError::kTlsHandshake:
            return failure(Outcome::kRetry, "TLS handshake failed");
        case TransportError::kCertificate:
            return failure(Outcome::kRetry, "TLS certificate not valid for the server name");
        case TransportError::kUntrusted:
            return failure(Outcome::kRetry, "TLS certificate not trusted");
        case TransportError::kOverflow:
            return failure(Outcome::kRetry, "the SMTP server sent a reply that is not valid");
        case TransportError::kUnexpectedData:
            return failure(Outcome::kRetry, "unexpected data before TLS");
    }
    std::unreachable();
}

/// Returns whether @p text has a character that would end or change a command.
bool unsafeInCommand(std::string_view text) {
    return std::ranges::any_of(text, [](char c) {
        return c == '\r' || c == '\n' || c == '<' || c == '>' || c == ' ' || c == '\0';
    });
}

/// Returns whether @p c is a digit of ASCII.
bool isDigit(char c) { return c >= '0' && c <= '9'; }

/// Returns @p text with its ASCII letters in upper case, and any other byte as it is.
std::string upper(std::string_view text) {
    std::string out(text);
    std::ranges::transform(out, out.begin(), [](char c) {
        return c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c;
    });
    return out;
}

/// Returns whether the reply to EHLO advertises the extension @p name.
bool offers(const Reply& ehlo, std::string_view name) {
    return std::ranges::any_of(ehlo.text,
                               [&](const std::string& line) { return upper(line) == name; });
}

/// Returns whether the reply to EHLO advertises AUTH with the mechanism PLAIN.
bool offersAuthPlain(const Reply& ehlo) {
    return std::ranges::any_of(ehlo.text, [](const std::string& line) {
        const std::string text = upper(line);
        if (!text.starts_with("AUTH ")) {
            return false;
        }
        std::string_view mechanisms = std::string_view(text).substr(5);
        while (!mechanisms.empty()) {
            const size_t space = mechanisms.find(' ');
            if (mechanisms.substr(0, space) == "PLAIN") {
                return true;
            }
            mechanisms.remove_prefix(space == std::string_view::npos ? mechanisms.size()
                                                                     : space + 1);
        }
        return false;
    });
}

/// The conversation with a server for one request.
class Conversation {
  public:
    /// Talks to @p transport for @p request, with the waits @p timeouts.
    Conversation(SmtpTransport& transport, const SmtpTimeouts& timeouts, const SmtpRequest& request)
        : transport_(transport), timeouts_(timeouts), request_(request) {}

    /// Runs all the steps and returns how they ended.
    SmtpResult run() {
        const auto done = steps();
        if (!done) {
            return done.error();
        }
        // The message is accepted, so nothing that follows may change that.
        [[maybe_unused]] const auto quit = transport_.write("QUIT\r\n", timeouts_.quit);
        return SmtpResult{.outcome = Outcome::kDelivered, .error = ""};
    }

  private:
    /// Returns the steps up to the acceptance of the message, or the failure.
    Step<void> steps() {
        if (const auto up = transport_.connect(request_.server, request_.port,
                                               request_.implicit_tls, timeouts_.connect);
            !up) {
            return failureOf(up.error());
        }
        if (const auto greeting = expect(timeouts_.reply, {220}, "greeting refused"); !greeting) {
            return std::unexpected(greeting.error());
        }
        auto capabilities = ehlo();
        if (!capabilities) {
            return std::unexpected(capabilities.error());
        }
        if (!request_.implicit_tls) {
            if (const auto secured = startTls(*capabilities); !secured) {
                return secured;
            }
            // What the server said before TLS counts for nothing, it could be forged.
            capabilities = ehlo();
            if (!capabilities) {
                return std::unexpected(capabilities.error());
            }
        }
        if (!offersAuthPlain(*capabilities)) {
            return failure(Outcome::kDropped, "the SMTP server does not offer AUTH PLAIN");
        }
        return send();
    }

    /// Asks for TLS, which the server must offer in @p capabilities, and runs the handshake.
    Step<void> startTls(const Reply& capabilities) {
        if (!offers(capabilities, "STARTTLS")) {
            return failure(Outcome::kDropped, "the SMTP server does not offer STARTTLS");
        }
        if (const auto go = exchange("STARTTLS", timeouts_.reply, {220}, "STARTTLS refused"); !go) {
            return std::unexpected(go.error());
        }
        // Whatever follows the reply on the plain connection would be taken for the answer of
        // the TLS session (RFC 3207), so it ends the conversation.
        if (!buffer_.empty()) {
            return failureOf(TransportError::kUnexpectedData);
        }
        if (const auto secured = transport_.startTls(request_.server, timeouts_.connect);
            !secured) {
            return failureOf(secured.error());
        }
        return {};
    }

    /// Authenticates, sends the envelope and the message, and waits for its acceptance.
    Step<void> send() {
        const std::string credentials =
            std::string(1, '\0') + request_.username + std::string(1, '\0') + request_.password;
        const Duration wait = timeouts_.reply;
        if (const auto ok = exchange("AUTH PLAIN " + base64Encode(credentials), wait, {235},
                                     "authentication rejected");
            !ok) {
            return std::unexpected(ok.error());
        }
        if (const auto ok =
                exchange("MAIL FROM:<" + request_.from + ">", wait, {250}, "sender rejected");
            !ok) {
            return std::unexpected(ok.error());
        }
        for (const std::string& to : request_.to) {
            if (const auto ok =
                    exchange("RCPT TO:<" + to + ">", wait, {250, 251}, "recipient rejected");
                !ok) {
                return std::unexpected(ok.error());
            }
        }
        if (const auto ok = exchange("DATA", wait, {354}, "DATA refused"); !ok) {
            return std::unexpected(ok.error());
        }
        std::string body = dotStuffed(request_.message);
        if (!body.ends_with("\r\n")) {
            body += "\r\n";
        }
        body += ".\r\n";
        // The writing and the answer to it share the longest wait. A failure from here on is a
        // retry, although the server may have the message already.
        const auto deadline = std::chrono::steady_clock::now() + timeouts_.final_reply;
        if (const auto written = transport_.write(body, timeouts_.final_reply); !written) {
            return failureOf(written.error());
        }
        if (const auto ok =
                expect(deadline - std::chrono::steady_clock::now(), {250}, "message rejected");
            !ok) {
            return std::unexpected(ok.error());
        }
        return {};
    }

    /// Sends the command @p text and reads the reply, which must have one of the codes @p accepted
    /// or else is the failure @p step. The writing and the reply share one wait of @p timeout.
    Step<Reply> exchange(const std::string& text, Duration timeout,
                         std::initializer_list<int> accepted, std::string_view step) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        if (const auto written = transport_.write(text + "\r\n", timeout); !written) {
            return failureOf(written.error());
        }
        return expect(deadline - std::chrono::steady_clock::now(), accepted, step);
    }

    /// Sends EHLO and returns the reply.
    Step<Reply> ehlo() {
        // The client calls itself by the address of its connection, which is always valid.
        const auto self = transport_.localAddress();
        if (!self) {
            return failureOf(self.error());
        }
        return exchange("EHLO " + *self, timeouts_.reply, {250}, "EHLO rejected");
    }

    /// Reads a reply within @p timeout, whose code must be one of @p accepted. Another code is
    /// the failure @p step with that code.
    Step<Reply> expect(Duration timeout, std::initializer_list<int> accepted,
                       std::string_view step) {
        auto reply = readReply(timeout);
        if (!reply || std::ranges::find(accepted, reply->code) != accepted.end()) {
            return reply;
        }
        const Outcome outcome =
            reply->code >= 500 && reply->code < 600 ? Outcome::kDropped : Outcome::kRetry;
        return failure(outcome,
                       "SMTP " + std::string(step) + " (" + std::to_string(reply->code) + ")");
    }

    /// Reads one reply, of one or more lines, within @p timeout. It may arrive in pieces.
    Step<Reply> readReply(Duration timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        Reply reply;
        while (true) {
            if (const auto line = takeLine(); line) {
                const auto done = addLine(reply, *line);
                if (!done) {
                    return std::unexpected(done.error());
                }
                if (*done) {
                    return reply;
                }
                continue;
            }
            if (buffer_.size() > kMaxReplyLine) {
                return malformed();
            }
            const Duration left = deadline - std::chrono::steady_clock::now();
            if (left <= Duration::zero()) {
                return failureOf(TransportError::kTimeout);
            }
            const auto more = transport_.read(left);
            if (!more) {
                return failureOf(more.error());
            }
            buffer_ += *more;
        }
    }

    /// Takes the first line from the buffer without its line end, if the buffer has a whole one.
    std::optional<std::string> takeLine() {
        const size_t end = buffer_.find('\n');
        if (end == std::string::npos) {
            return std::nullopt;
        }
        std::string line = buffer_.substr(0, end);
        buffer_.erase(0, end + 1);
        if (line.ends_with('\r')) {
            line.pop_back();
        }
        return line;
    }

    /// Adds @p line to @p reply. Returns whether it was the last line, or the failure that the
    /// reply is not valid.
    static Step<bool> addLine(Reply& reply, const std::string& line) {
        const bool digits =
            line.size() >= 3 && isDigit(line[0]) && isDigit(line[1]) && isDigit(line[2]);
        const bool separated =
            line.size() == 3 || (line.size() > 3 && (line[3] == ' ' || line[3] == '-'));
        if (!digits || !separated || line.size() > kMaxReplyLine ||
            reply.text.size() >= kMaxReplyLines) {
            return malformed();
        }
        const int code = ((line[0] - '0') * 100) + ((line[1] - '0') * 10) + (line[2] - '0');
        if (!reply.text.empty() && code != reply.code) {
            return malformed();
        }
        reply.code = code;
        reply.text.push_back(line.size() > 4 ? line.substr(4) : "");
        return line.size() == 3 || line[3] == ' ';
    }

    /// Returns the failure for a reply that is not valid.
    static std::unexpected<SmtpResult> malformed() {
        return failure(Outcome::kRetry, "the SMTP server sent a reply that is not valid");
    }

    SmtpTransport& transport_;      ///< The connection.
    const SmtpTimeouts& timeouts_;  ///< The waits.
    const SmtpRequest& request_;    ///< What to send.
    std::string buffer_;            ///< What came in and is not a part of a reply yet.
};

}  // namespace

std::string dotStuffed(std::string_view message) {
    std::string out;
    out.reserve(message.size() + 16);
    bool line_start = true;
    for (const char c : message) {
        if (line_start && c == '.') {
            out += '.';
        }
        out += c;
        line_start = c == '\n';
    }
    return out;
}

SmtpSession::SmtpSession(SmtpTransport& transport, SmtpTimeouts timeouts)
    : transport_(transport), timeouts_(timeouts) {}

SmtpResult SmtpSession::run(const SmtpRequest& request) {
    const bool valid = !request.server.empty() && !request.to.empty() &&
                       !unsafeInCommand(request.from) && !request.from.empty() &&
                       std::ranges::none_of(request.to, [](const std::string& to) {
                           return to.empty() || unsafeInCommand(to);
                       });
    if (!valid) {
        return SmtpResult{.outcome = Outcome::kDropped, .error = "the SMTP request is not valid"};
    }
    return Conversation(transport_, timeouts_, request).run();
}

}  // namespace marmot::email
