#pragma once

#include <cstddef>
#include <string>
#include <string_view>

#include "modules/sinks/notification.h"

namespace marmot {

/// The limits of a chat message in bytes. They are those of a Discord embed, the tightest of the
/// chat services, and Discord counts characters, so they are safe.
inline constexpr size_t kTitleMax = 256;          ///< Longest title.
inline constexpr size_t kTextMax = 4096;          ///< Longest text.
inline constexpr size_t kFieldsMax = 25;          ///< Most fields.
inline constexpr size_t kFieldNameMax = 256;      ///< Longest field name.
inline constexpr size_t kFieldValueMax = 1024;    ///< Longest field value.
inline constexpr size_t kFooterMax = 2048;        ///< Longest footer text.
inline constexpr size_t kDiscordTotalMax = 6000;  ///< Most text of all parts of a Discord embed.

/// Returns @p text if it is valid UTF-8, else with every non-ASCII byte replaced by `?`.
///
/// Discord answers an invalid byte with an error for the whole message.
std::string validUtf8(std::string_view text);

/// Escapes @p text for the Markdown of Discord and Mattermost, so that text from the network
/// shows as it is.
///
/// A backslash goes before the control characters of Markdown, and a zero-width space after
/// each `@`, so that no mention forms. Text that is not valid UTF-8 loses its non-ASCII bytes.
std::string escapeMarkdown(std::string_view text);

/// Escapes `&`, `<` and `>` for the mrkdwn of Slack, so that no mention or link forms from text
/// from the network. Text that is not valid UTF-8 loses its non-ASCII bytes.
std::string escapeSlack(std::string_view text);

/// Renders @p notification as the JSON body of a Discord webhook with one embed.
///
/// The text is cut to the limits of Discord, the fields that do not fit are left out, and no
/// mention is allowed.
std::string renderDiscord(const Notification& notification);

/// Renders @p notification as the JSON body of a Slack webhook with one attachment, which looks
/// like the Discord embed. The text is cut to the limits and then escaped.
std::string renderSlack(const Notification& notification);

/// Renders @p notification as the JSON body of a Mattermost webhook, the attachment of
/// renderSlack() with the Markdown of Mattermost in the text and the fields. The title and the
/// footer are plain text there.
std::string renderMattermost(const Notification& notification);

/// The version of the JSON of renderWebhook(), in its key `schema`.
inline constexpr std::string_view kWebhookSchema = "marmot-alert/1";

/// Renders @p notification as the JSON of Marmot for a generic webhook.
///
/// The keys are `schema`, `status` (firing, changed, resolved or test), `type`, `title`,
/// `summary`, `severity`, `peak`, `subject`, `details` (an object), `router` and, if the wall time
/// is usable, `time`. Text that is not valid UTF-8 loses its non-ASCII bytes.
std::string renderWebhook(const Notification& notification);

/// Renders @p notification as one line for the system log, without control characters.
std::string renderSyslogLine(const Notification& notification);

/// Returns the priority of the system log (LOG_INFO and so on) for @p severity.
int syslogPriority(Severity severity);

}  // namespace marmot
