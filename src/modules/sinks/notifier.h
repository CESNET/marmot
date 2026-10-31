#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/timer.h"
#include "modules/sinks/notification.h"
#include "openwrt/http_client.h"

namespace marmot {

/// The kinds of channels.
enum class ChannelType : uint8_t {
    kDiscord,     ///< A message through a Discord webhook.
    kWebhook,     ///< The JSON of Marmot to any HTTP receiver, see renderWebhook().
    kSlack,       ///< A message through a Slack webhook.
    kMattermost,  ///< A message through a Mattermost webhook.
};

/// Returns the name of @p type as the configuration writes it.
std::string_view channelTypeName(ChannelType type);

/// Returns the type named @p name, or std::nullopt if there is none.
std::optional<ChannelType> channelTypeFromName(std::string_view name);

/// Returns whether a channel of @p type may send to @p url: an https:// address with a host, or
/// for a webhook or Mattermost also an http:// one, since such a receiver is often in the local
/// network.
bool validChannelUrl(ChannelType type, std::string_view url);

/// How much of an alert a channel sends.
enum class DetailLevel : uint8_t {
    kFull,     ///< Everything.
    kMinimal,  ///< What minimalOf() leaves, nothing that the network told.
};

/// The settings of one channel.
struct ChannelConfig {
    std::string name;                               ///< Identifies the channel.
    ChannelType type = ChannelType::kDiscord;       ///< Where the messages go.
    bool enabled = true;                            ///< Whether the channel sends.
    Severity min_severity = Severity::kInfo;        ///< The least serious alert that is sent.
    DetailLevel detail_level = DetailLevel::kFull;  ///< How much of an alert is sent.
    std::string url;                                ///< The webhook, which holds a secret.
};

/// Where the test message of a channel stands.
enum class TestState : uint8_t {
    kNone,     ///< No test was made since the channel started.
    kSending,  ///< The test message is on its way.
    kSent,     ///< The last test message was accepted.
    kFailed,   ///< The last test message failed, test_error says why.
};

/// What Notifier::test() did.
enum class TestStart : uint8_t {
    kStarted,    ///< The test message is on its way.
    kNoChannel,  ///< There is no such channel, or it is disabled.
    kBusy,       ///< The previous test of the channel is still on its way.
};

/// How a channel is doing. It never holds the URL.
struct ChannelStatus {
    std::string name;                          ///< The channel.
    ChannelType type = ChannelType::kDiscord;  ///< Where the messages go.
    bool enabled = true;                       ///< Whether the channel sends.
    Severity min_severity = Severity::kInfo;   ///< The least serious alert that is sent.
    bool credential_set = false;               ///< Whether the channel has a URL.
    size_t queued = 0;                         ///< Messages that wait for the channel.
    uint64_t sent = 0;                         ///< Messages that went out.
    uint64_t dropped = 0;                      ///< Messages that were given up.
    std::optional<TimePoint> last_success;     ///< When a message last went out.
    std::string last_error;                    ///< The last problem, without the URL.
    std::optional<TimePoint> last_error_time;  ///< When it happened.
    TestState test_state = TestState::kNone;   ///< How the last test message went.
    std::string test_error;                    ///< Why it failed, without the URL.
};

/// Writes every alert to the system log and sends it to the configured channels.
///
/// The log line is written whatever the channels are. While the notifications are muted, the
/// channels get nothing. A message passes a channel when the highest severity of its alert
/// reaches the minimum of the channel, and the priority of the log line follows the current
/// severity. A channel of the minimal detail level sends what minimalOf() leaves of the message.
/// A channel keeps a queue of 100 messages and sends one at a time. A rate limit (429) waits for
/// the time that the server gives, up to an hour, and tries again, and does not change the backoff
/// of the errors. A server error or a network error is tried again after 30 seconds, doubled each
/// time up to 15 minutes, with no limit of attempts. Any other answer means a wrong configuration:
/// the message is dropped and the problem recorded. A full queue drops its oldest message.
///
/// A test message goes out at once, on its own request, whatever the queue and the waits of the
/// channel are. It is tried once, and its outcome is kept apart from the alerts: it changes the
/// counters and the last success or error of the channel no more than a log line does.
///
/// The HttpTransport and the timers must outlive the Notifier.
class Notifier {
  public:
    /// The most messages that a channel keeps.
    static constexpr size_t kMaxQueue = 100;
    /// The wait after the first failure.
    static constexpr Duration kInitialBackoff = std::chrono::seconds{30};
    /// The longest wait after failures.
    static constexpr Duration kMaxBackoff = std::chrono::minutes{15};
    /// The longest wait that a rate limit may ask for.
    static constexpr Duration kMaxRateLimitWait = std::chrono::hours{1};
    /// The wait after a rate limit that does not say how long.
    static constexpr Duration kDefaultRateLimitWait = std::chrono::seconds{5};

    /// Writes a line to the system log with a priority.
    using SyslogWriter = std::function<void(int priority, const std::string& line)>;
    /// Tells whether the notifications are muted now.
    using MutedFn = std::function<bool()>;

    /// Creates a notifier without channels.
    /// @param clock Gives the times of the status.
    /// @param timers Creates the timers for the waits.
    /// @param http Sends the requests of the channels.
    /// @param syslog Writes the log line of every alert.
    /// @param muted Tells whether the notifications are muted, never if empty.
    Notifier(const Clock& clock, TimerFactory& timers, HttpTransport& http, SyslogWriter syslog,
             MutedFn muted = {});

    Notifier(const Notifier&) = delete;
    Notifier& operator=(const Notifier&) = delete;
    ~Notifier();

    /// Sets the channels. A channel with the same name, type and URL as before keeps its queue,
    /// its health and its test, and takes the new minimum severity, detail level and switch. A
    /// new detail level drops the messages that wait and the one on its way, which were rendered
    /// with the old one. The other channels start anew, and the ones that are gone have their
    /// request cancelled.
    void configure(std::vector<ChannelConfig> channels);

    /// Writes @p notification to the system log and, unless the notifications are muted, hands
    /// it to the channels that it passes.
    void send(const Notification& notification);

    /// Drops the messages that wait in every channel, cancels those on their way and ends the
    /// waits after errors and rate limits, for a mute. The tests go on.
    void discard();

    /// Sends @p notification at once on the channel @p name, whatever its minimum severity, the
    /// queue, the waits and a mute, and tries it once. The outcome is in the status of the channel.
    TestStart test(const std::string& name, const Notification& notification);

    /// Returns how the channels are doing, in the order of the configuration.
    std::vector<ChannelStatus> status() const;

  private:
    struct Channel;

    const Clock& clock_;                              ///< Gives the times of the status.
    TimerFactory& timers_;                            ///< Creates the timers.
    HttpTransport& http_;                             ///< Sends the requests.
    SyslogWriter syslog_;                             ///< Writes the log lines.
    MutedFn muted_;                                   ///< Tells whether to send nothing.
    std::vector<std::unique_ptr<Channel>> channels_;  ///< In the order of the configuration.
};

}  // namespace marmot
