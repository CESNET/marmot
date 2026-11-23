#include "modules/sinks/renderers.h"

#include <sys/syslog.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/utf8.h"
#include "modules/sinks/notification.h"
#include "openwrt/blob.h"

namespace marmot {

namespace {

/// The longest line for the system log, in bytes.
constexpr size_t kSyslogLineMax = 1000;

/// The colours of the embeds.
constexpr int64_t kColorInfo = 0x3498DB;      ///< Blue.
constexpr int64_t kColorWarning = 0xE67E22;   ///< Orange.
constexpr int64_t kColorCritical = 0xE74C3C;  ///< Red.
constexpr int64_t kColorResolved = 0x2ECC71;  ///< Green.
constexpr int64_t kColorTest = 0x95A5A6;      ///< Grey.

/// A zero-width space.
constexpr std::string_view kZeroWidthSpace = "\xE2\x80\x8B";

/// Cuts @p text to @p max bytes, without leaving a backslash at the end that would escape
/// nothing.
std::string cutEscaped(std::string_view text, size_t max) {
    std::string cut = cutUtf8(text, max);
    size_t trailing = 0;
    while (trailing < cut.size() && cut[cut.size() - 1 - trailing] == '\\') {
        ++trailing;
    }
    if (trailing % 2 == 1) {
        cut.pop_back();
    }
    return cut;
}

/// Returns the colour of @p notification.
int64_t colorOf(const Notification& notification) {
    if (notification.kind == NotificationKind::kTest) {
        return kColorTest;
    }
    if (notification.kind == NotificationKind::kResolved) {
        return kColorResolved;
    }
    switch (notification.severity) {
        case Severity::kInfo:
            return kColorInfo;
        case Severity::kWarning:
            return kColorWarning;
        case Severity::kCritical:
            return kColorCritical;
    }
    std::unreachable();
}

/// A field of the embed.
struct Field {
    std::string name;   ///< Its name.
    std::string value;  ///< Its value, never empty.
};

/// Returns the title of @p notification with the state of a resolution or a change in front.
std::string headline(const Notification& notification) {
    switch (notification.kind) {
        case NotificationKind::kResolved:
            return "Resolved: " + notification.title;
        case NotificationKind::kChanged:
            return "Changed: " + notification.title;
        case NotificationKind::kFiring:
        case NotificationKind::kTest:
            return notification.title;
    }
    std::unreachable();
}

/// Returns the subject and the details of @p notification as fields, at most kFieldsMax, with
/// each value made by @p text from the raw one.
std::vector<Field> fieldsOf(const Notification& notification,
                            const std::function<std::string(std::string_view)>& text) {
    std::vector<Field> fields;
    const auto add = [&](std::string_view name, std::string_view value) {
        if (fields.size() < kFieldsMax) {
            std::string shown = text(value);
            fields.push_back(Field{.name = cutUtf8(validUtf8(name), kFieldNameMax),
                                   .value = shown.empty() ? "-" : std::move(shown)});
        }
    };
    if (!notification.subject.empty()) {
        add("Subject", notification.subject);
    }
    for (const Detail& detail : notification.details) {
        add(detail.key, detail.value);
    }
    return fields;
}

/// How the parts of an attachment are made safe.
struct Escapes {
    std::string (*text)(std::string_view);   ///< The text and the field values.
    std::string (*plain)(std::string_view);  ///< The title and the footer, which are plain text.
};

/// Renders @p notification as a Slack attachment, which Mattermost understands as well, with its
/// parts made safe by @p escapes.
std::string renderAttachment(const Notification& notification, Escapes escapes) {
    const auto escape = escapes.text;
    const auto plain = escapes.plain;
    const std::string title = plain(cutUtf8(headline(notification), kTitleMax));
    const std::vector<Field> fields = fieldsOf(notification, [&](std::string_view value) {
        return escape(cutUtf8(value, kFieldValueMax));
    });
    BlobBuilder out;
    out.addString("username", "Marmot");
    {
        const auto attachments = out.openArray("attachments");
        const auto attachment = out.openTable("");
        out.addString("fallback", title);
        out.addString("color", std::format("#{:06X}", colorOf(notification)));
        out.addString("title", title);
        out.addString("text", escape(cutUtf8(notification.summary, kTextMax)));
        {
            const auto list = out.openArray("fields");
            for (const Field& field : fields) {
                const auto item = out.openTable("");
                out.addString("title", field.name);
                out.addString("value", field.value);
                out.addBool("short", true);
            }
        }
        out.addString("footer", plain(cutUtf8(notification.router, kFooterMax)));
        if (notification.time) {
            out.addInt64("ts", std::chrono::floor<std::chrono::seconds>(*notification.time)
                                   .time_since_epoch()
                                   .count());
        }
    }
    return out.toJson();
}

/// Returns @p text without the control characters, for a line of the log.
std::string oneLine(std::string_view text) {
    std::string line(text);
    std::ranges::replace_if(
        line, [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; }, ' ');
    return line;
}

/// Returns the word for the state of the notification.
std::string_view kindName(NotificationKind kind) {
    switch (kind) {
        case NotificationKind::kFiring:
            return "firing";
        case NotificationKind::kResolved:
            return "resolved";
        case NotificationKind::kChanged:
            return "changed";
        case NotificationKind::kTest:
            return "test";
    }
    std::unreachable();
}

/// Returns @p time as in ISO 8601 in UTC, such as `2027-01-15T08:00:00Z`.
std::string isoTime(Clock::WallTime time) {
    return std::format("{:%Y-%m-%dT%H:%M:%SZ}", std::chrono::floor<std::chrono::seconds>(time));
}

}  // namespace

std::string validUtf8(std::string_view text) {
    std::string plain(text);
    if (!isValidUtf8(plain)) {
        std::ranges::replace_if(
            plain, [](char c) { return static_cast<unsigned char>(c) >= 0x80; }, '?');
    }
    return plain;
}

std::string escapeMarkdown(std::string_view text) {
    const std::string plain = validUtf8(text);
    std::string escaped;
    escaped.reserve(plain.size());
    for (const char c : plain) {
        if (std::string_view("\\*_~`|>#-[]()").find(c) != std::string_view::npos) {
            escaped += '\\';
            escaped += c;
        } else if (c == '@') {
            escaped += c;
            escaped += kZeroWidthSpace;
        } else {
            escaped += c;
        }
    }
    return escaped;
}

std::string renderDiscord(const Notification& notification) {
    const std::string title = cutUtf8(validUtf8(headline(notification)), kTitleMax);
    std::string description = cutEscaped(escapeMarkdown(notification.summary), kTextMax);
    const std::string footer = cutUtf8(validUtf8(notification.router), kFooterMax);
    std::vector<Field> fields = fieldsOf(notification, [](std::string_view value) {
        return cutEscaped(escapeMarkdown(value), kFieldValueMax);
    });

    // The parts together may hold 6000 characters: the fields at the end go first.
    const auto total = [&] {
        return std::ranges::fold_left(fields, title.size() + description.size() + footer.size(),
                                      [](size_t sum, const Field& field) {
                                          return sum + field.name.size() + field.value.size();
                                      });
    };
    while (total() > kDiscordTotalMax && !fields.empty()) {
        fields.pop_back();
    }
    if (total() > kDiscordTotalMax) {
        description = cutEscaped(description, description.size() - (total() - kDiscordTotalMax));
    }

    BlobBuilder out;
    out.addString("username", "Marmot");
    {
        const auto embeds = out.openArray("embeds");
        const auto embed = out.openTable("");
        out.addString("title", title);
        out.addString("description", description);
        out.addInt64("color", colorOf(notification));
        {
            const auto list = out.openArray("fields");
            for (const Field& field : fields) {
                const auto item = out.openTable("");
                out.addString("name", field.name);
                out.addString("value", field.value);
                out.addBool("inline", true);
            }
        }
        {
            const auto foot = out.openTable("footer");
            out.addString("text", footer);
        }
        if (notification.time) {
            out.addString("timestamp", isoTime(*notification.time));
        }
    }
    {
        const auto mentions = out.openTable("allowed_mentions");
        const auto parse = out.openArray("parse");
    }
    return out.toJson();
}

std::string escapeSlack(std::string_view text) {
    const std::string plain = validUtf8(text);
    std::string escaped;
    escaped.reserve(plain.size());
    for (const char c : plain) {
        switch (c) {
            case '&':
                escaped += "&amp;";
                break;
            case '<':
                escaped += "&lt;";
                break;
            case '>':
                escaped += "&gt;";
                break;
            default:
                escaped += c;
        }
    }
    return escaped;
}

std::string renderSlack(const Notification& notification) {
    // Slack reads &, < and > in every part.
    return renderAttachment(notification, Escapes{.text = escapeSlack, .plain = escapeSlack});
}

std::string renderMattermost(const Notification& notification) {
    return renderAttachment(notification, Escapes{.text = escapeMarkdown, .plain = validUtf8});
}

std::string renderWebhook(const Notification& notification) {
    BlobBuilder out;
    out.addString("schema", kWebhookSchema);
    out.addString("status", kindName(notification.kind));
    out.addString("type", notification.type);
    out.addString("title", validUtf8(notification.title));
    out.addString("summary", validUtf8(notification.summary));
    out.addString("severity", severityName(notification.severity));
    out.addString("peak", severityName(notification.peak));
    out.addString("subject", validUtf8(notification.subject));
    {
        const auto details = out.openTable("details");
        for (const Detail& detail : notification.details) {
            out.addString(detail.key, validUtf8(detail.value));
        }
    }
    out.addString("router", validUtf8(notification.router));
    if (notification.time) {
        out.addString("time", isoTime(*notification.time));
    }
    return out.toJson();
}

std::string renderSyslogLine(const Notification& notification) {
    std::string line;
    line.append(kindName(notification.kind)).append(" ").append(notification.type);
    line.append(": ").append(oneLine(notification.summary));
    if (!notification.subject.empty()) {
        line.append(" subject=").append(oneLine(notification.subject));
    }
    // A resolution has no details, so the key is what tells two incidents of a subject apart.
    if (!notification.key.empty()) {
        line.append(" key=").append(oneLine(notification.key));
    }
    for (const Detail& detail : notification.details) {
        line.append(" ").append(oneLine(detail.key)).append("=").append(oneLine(detail.value));
    }
    return cutUtf8(line, kSyslogLineMax);
}

int syslogPriority(Severity severity) {
    switch (severity) {
        case Severity::kInfo:
            return LOG_INFO;
        case Severity::kWarning:
            return LOG_WARNING;
        case Severity::kCritical:
            return LOG_CRIT;
    }
    std::unreachable();
}

}  // namespace marmot
