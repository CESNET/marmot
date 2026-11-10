#include "email/smtp_timeouts.h"

#include <cstddef>
#include <cstdint>

#include "core/clock.h"

namespace marmot::email {

Duration longestSmtpRun(size_t recipients, bool implicit_tls, const SmtpTimeouts& timeouts) {
    // The greeting, EHLO, AUTH, MAIL, DATA and a RCPT for each recipient wait for a reply time
    // each. STARTTLS adds its command and a second EHLO, and a handshake.
    size_t replies = 5 + recipients;
    Duration total = timeouts.connect + timeouts.final_reply + timeouts.quit;
    if (!implicit_tls) {
        replies += 2;
        total += timeouts.connect;
    }
    return total + static_cast<int64_t>(replies) * timeouts.reply;
}

}  // namespace marmot::email
