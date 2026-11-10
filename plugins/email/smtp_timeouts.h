#pragma once

#include <chrono>
#include <cstddef>

#include "core/clock.h"

namespace marmot::email {

/// The longest waits of a conversation. A step, which is a command and its reply, waits for
/// one of them in all.
struct SmtpTimeouts {
    Duration connect = std::chrono::seconds{15};     ///< The connection with the TLS handshake.
    Duration reply = std::chrono::seconds{60};       ///< The greeting and each command.
    Duration final_reply = std::chrono::minutes{5};  ///< The message and the reply to it.
    Duration quit = std::chrono::seconds{5};         ///< The QUIT after the acceptance.
};

/// Returns the longest that a conversation of SmtpSession can take for @p recipients and the
/// connection kind, which is a bound for a process that waits for it.
///
/// It counts every wait: the connection, the greeting, EHLO, for STARTTLS also its command, the
/// handshake and a second EHLO, then AUTH, MAIL, a RCPT for each recipient, DATA, the message with
/// its reply and QUIT. The lookup of the name is not bounded by the helper, so only the margin that
/// the caller adds covers it.
Duration longestSmtpRun(size_t recipients, bool implicit_tls, const SmtpTimeouts& timeouts);

}  // namespace marmot::email
