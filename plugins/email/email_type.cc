#include "email/email_type.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/utf8.h"
#include "email/address.h"
#include "email/mime.h"
#include "email/smtp_request.h"
#include "email/smtp_session.h"
#include "email/smtp_timeouts.h"
#include "modules/sinks/channel.h"
#include "modules/sinks/notification.h"
#include "modules/sinks/renderers.h"
#include "openwrt/helper_process.h"

namespace marmot::email {

namespace {

/// The longest line of a header, which a list of addresses is folded to.
constexpr size_t kHeaderLine = 78;
/// The most bytes of the user name and of the password, which keep the command of AUTH PLAIN
/// (with its initial response in Base64) within the 512 bytes that a command line may have.
constexpr size_t kMaxLogin = 128;
/// The most bytes of the subject, which are encoded.
constexpr size_t kMaxSubjectBytes = 200;
/// The domain of a Message-ID when the router has no name that is valid in one.
constexpr std::string_view kFallbackDomain = "marmot.invalid";
/// The most bytes of the text of the message that come from the notification. They are bounded
/// before, and these bounds keep the message far below what the helper takes.
constexpr size_t kSummaryMax = 1024;  ///< The summary.
constexpr size_t kLabelMax = 64;      ///< The key of a detail.
constexpr size_t kValueMax = 256;     ///< A value, the subject and the router.
constexpr size_t kMostDetails = 16;   ///< The most details.
/// What the helper says when it did not answer as it should.
constexpr std::string_view kHelperFailed = "the SMTP helper failed";

/// What the options of a channel say, read once for a check, a rendering and a delivery.
struct Settings {
    std::string server;           ///< The server.
    uint16_t port = 0;            ///< Its port.
    bool implicit_tls = false;    ///< Whether TLS starts at once.
    std::string username;         ///< The login.
    std::string password;         ///< The password of the login.
    std::string from;             ///< The sender.
    std::vector<std::string> to;  ///< The recipients.
};

/// Returns the only value of the option @p name, or why there is none. The message holds no
/// value, which may be a secret.
std::expected<std::string, std::string> onceOf(const ChannelOptions& options,
                                               const std::string& name) {
    const auto found = options.find(name);
    if (found == options.end() || found->second.empty() || found->second.front().empty()) {
        return std::unexpected("option " + name + " is required");
    }
    if (found->second.size() > 1) {
        return std::unexpected("option " + name + " must be given once");
    }
    return found->second.front();
}

/// Reads the port of @p text, which is a number from 1 to 65535.
std::optional<uint16_t> portOf(const std::string& text) {
    unsigned int port = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), port);
    if (error != std::errc() || end != text.data() + text.size() || port < 1 || port > UINT16_MAX) {
        return std::nullopt;
    }
    return static_cast<uint16_t>(port);
}

/// Reads and checks the options, or returns why they are wrong.
std::expected<Settings, std::string> settingsOf(const ChannelOptions& options) {
    Settings settings;
    const auto server = onceOf(options, "server");
    if (!server) {
        return std::unexpected(server.error());
    }
    if (!validServer(*server)) {
        return std::unexpected("option server must be a host name");
    }
    settings.server = *server;
    // A security that is not there is the default, one that is empty is an error.
    std::string security = "starttls";
    if (options.contains("security")) {
        const auto given = onceOf(options, "security");
        if (!given) {
            return std::unexpected(given.error());
        }
        security = *given;
    }
    if (security != "starttls" && security != "tls") {
        return std::unexpected("option security must be starttls or tls");
    }
    settings.implicit_tls = security == "tls";
    settings.port = settings.implicit_tls ? 465 : 587;
    if (options.contains("port")) {
        const auto given = onceOf(options, "port");
        if (!given) {
            return std::unexpected(given.error());
        }
        const auto port = portOf(*given);
        if (!port) {
            return std::unexpected("option port must be a number from 1 to 65535");
        }
        settings.port = *port;
    }
    const auto username = onceOf(options, "username");
    if (!username) {
        return std::unexpected(username.error());
    }
    const auto password = onceOf(options, "password");
    if (!password) {
        return std::unexpected(password.error());
    }
    if (username->size() > kMaxLogin) {
        return std::unexpected("option username must be at most 128 bytes");
    }
    if (password->size() > kMaxLogin) {
        return std::unexpected("option password must be at most 128 bytes");
    }
    settings.username = *username;
    settings.password = *password;
    const auto from = onceOf(options, "from");
    if (!from) {
        return std::unexpected(from.error());
    }
    if (!validAddress(*from)) {
        return std::unexpected("option from must be an e-mail address");
    }
    settings.from = *from;
    const auto to = options.find("to");
    if (to == options.end() || to->second.empty() ||
        to->second.size() > EmailType::kMaxRecipients ||
        !std::ranges::all_of(to->second, validAddress)) {
        return std::unexpected("option to must be a list of 1 to 10 e-mail addresses");
    }
    settings.to = to->second;
    return settings;
}

/// Returns @p text as one line of valid UTF-8 of at most @p max bytes, which holds no control
/// character.
std::string lineOf(std::string_view text, size_t max) {
    std::string line = cutUtf8(validUtf8(text), max);
    std::ranges::replace_if(
        line, [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; }, ' ');
    return line;
}

/// Returns the header `To` for @p addresses, folded to lines of at most kHeaderLine characters
/// between the addresses, with its CRLF.
std::string toHeader(const std::vector<std::string>& addresses) {
    std::string out = "To:";
    size_t column = out.size();
    bool line_has_address = false;
    for (size_t i = 0; i < addresses.size(); ++i) {
        const std::string word = " " + addresses[i] + (i + 1 < addresses.size() ? "," : "");
        // An address that does not fit starts a line, unless it is the first of its line already.
        if (line_has_address && column + word.size() > kHeaderLine) {
            out += "\r\n";
            column = 0;
        }
        out += word;
        column += word.size();
        line_has_address = true;
    }
    return out + "\r\n";
}

/// Returns the subject of the message for @p notification: its title, with the state of a
/// resolution or a change in front as the chat messages have it, and the name that the user
/// gave to the subject in brackets.
std::string subjectOf(const Notification& notification) {
    std::string subject;
    if (notification.kind == NotificationKind::kResolved) {
        subject = "Resolved: ";
    } else if (notification.kind == NotificationKind::kChanged) {
        subject = "Changed: ";
    }
    subject += notification.title;
    if (!notification.subject_name.empty()) {
        subject += " (" + notification.subject_name + ")";
    }
    return subject;
}

/// Returns the text of the body for @p notification, with line feeds between the lines.
std::string bodyOf(const Notification& notification) {
    std::string body = lineOf(notification.summary, kSummaryMax) + "\n\n";
    body += "Severity: " + std::string(severityName(notification.severity)) + "\n";
    if (!notification.subject.empty()) {
        body += "Subject: " + lineOf(notification.subject, kValueMax) + "\n";
    }
    size_t count = 0;
    for (const Detail& detail : notification.details) {
        if (++count > kMostDetails) {
            break;
        }
        body += lineOf(detail.key, kLabelMax) + ": " + lineOf(detail.value, kValueMax) + "\n";
    }
    if (notification.time) {
        body += std::format("Time: {:%Y-%m-%d %H:%M:%S} UTC\n",
                            std::chrono::floor<std::chrono::seconds>(*notification.time));
    }
    body += "Router: " + lineOf(notification.router, kValueMax) + "\n";
    return body;
}

/// A delivery that is a helper process.
class HelperDelivery final : public Delivery {
  public:
    /// Starts @p helper with @p request and reports to @p callback, which gets what the helper
    /// answers, or a retry if it does not.
    HelperDelivery(const std::string& helper, const std::string& request, Duration deadline,
                   ChannelType::Callback callback)
        : process_(HelperProcess::start(
              helper, {}, request, deadline, "SMTP helper",
              [callback =
                   std::move(callback)](std::expected<std::string, std::string> answer) mutable {
                  callback(resultOf(answer));
              })) {}

  private:
    /// Turns the end of the helper into the end of the delivery.
    static DeliveryResult resultOf(const std::expected<std::string, std::string>& answer) {
        using Outcome = DeliveryResult::Outcome;
        if (!answer) {
            return DeliveryResult{
                .outcome = Outcome::kRetry, .error = std::string(kHelperFailed), .wait = {}};
        }
        const SmtpResult result = parseSmtpAnswer(*answer);
        switch (result.outcome) {
            case SmtpResult::Outcome::kDelivered:
                return DeliveryResult{.outcome = Outcome::kDelivered, .error = "", .wait = {}};
            case SmtpResult::Outcome::kRetry:
                return DeliveryResult{
                    .outcome = Outcome::kRetry, .error = result.error, .wait = {}};
            case SmtpResult::Outcome::kDropped:
                return DeliveryResult{
                    .outcome = Outcome::kDropped, .error = result.error, .wait = {}};
        }
        std::unreachable();
    }

    std::unique_ptr<HelperProcess> process_;  ///< The helper, killed with the delivery.
};

}  // namespace

EmailType::EmailType(const Clock& clock, std::string helper, std::function<uint64_t()> ids)
    : clock_(clock), helper_(std::move(helper)), ids_(std::move(ids)) {}

std::string_view EmailType::name() const { return "email"; }

std::expected<void, std::string> EmailType::check(const ChannelOptions& options) const {
    const auto settings = settingsOf(options);
    if (!settings) {
        return std::unexpected(settings.error());
    }
    return {};
}

std::string EmailType::render(const ChannelOptions& options, const Notification& notification) {
    const Settings settings = settingsOf(options).value_or(Settings{});
    std::string message = "From: " + settings.from + "\r\n" + toHeader(settings.to);
    message += subjectHeader(lineOf(subjectOf(notification), kMaxSubjectBytes));
    if (notification.time) {
        // The time of this rendering, in UTC, which is known only if the wall time is usable.
        message += std::format("Date: {:%a, %d %b %Y %H:%M:%S} +0000\r\n",
                               std::chrono::floor<std::chrono::seconds>(clock_.wallNow()));
    }
    const std::string domain =
        validHostName(notification.router) ? notification.router : std::string(kFallbackDomain);
    // The order of the arguments of a call is not defined, so the numbers are taken apart.
    const uint64_t high = ids_();
    const uint64_t low = ids_();
    message += std::format("Message-ID: <{:x}{:x}@{}>\r\n", high, low, domain);
    message += "MIME-Version: 1.0\r\n";
    message += "Content-Type: text/plain; charset=UTF-8\r\n";
    message += "Content-Transfer-Encoding: quoted-printable\r\n\r\n";
    return message + quotedPrintable(bodyOf(notification));
}

std::unique_ptr<Delivery> EmailType::deliver(const ChannelOptions& options,
                                             const std::string& message, Callback callback) {
    const Settings settings = settingsOf(options).value_or(Settings{});
    SmtpRequest request;
    request.server = settings.server;
    request.port = settings.port;
    request.implicit_tls = settings.implicit_tls;
    request.username = settings.username;
    request.password = settings.password;
    request.from = settings.from;
    request.to = settings.to;
    request.message = message;
    // The longest that the helper can take. The lookup of the name is not bounded by the helper
    // and is covered only by the margin.
    const Duration deadline =
        longestSmtpRun(request.to.size(), request.implicit_tls, {}) + HelperProcess::kLookupMargin;
    return std::make_unique<HelperDelivery>(helper_, smtpRequestJson(request), deadline,
                                            std::move(callback));
}

}  // namespace marmot::email
