#include "modules/sinks/renderers.h"

#include <sys/syslog.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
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

std::string escapeDiscord(std::string_view text) {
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
    std::string title = notification.title;
    if (notification.kind == NotificationKind::kResolved) {
        title = "Resolved: " + title;
    } else if (notification.kind == NotificationKind::kChanged) {
        title = "Changed: " + title;
    }
    title = cutUtf8(validUtf8(title), kDiscordTitleMax);
    std::string description =
        cutEscaped(escapeDiscord(notification.summary), kDiscordDescriptionMax);
    const std::string footer = cutUtf8(validUtf8(notification.router), kDiscordFooterMax);

    std::vector<Field> fields;
    const auto add = [&](std::string_view name, std::string_view value) {
        if (fields.size() < kDiscordFieldsMax) {
            std::string text = cutEscaped(escapeDiscord(value), kDiscordFieldValueMax);
            fields.push_back(Field{.name = cutUtf8(validUtf8(name), kDiscordFieldNameMax),
                                   .value = text.empty() ? "-" : std::move(text)});
        }
    };
    if (!notification.subject.empty()) {
        add("Subject", notification.subject);
    }
    for (const Detail& detail : notification.details) {
        add(detail.key, detail.value);
    }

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
