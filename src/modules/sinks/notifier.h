#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/timer.h"
#include "modules/sinks/channel.h"
#include "modules/sinks/notification.h"
#include "openwrt/http_client.h"

namespace marmot {

/// How much of an alert a channel sends.
enum class DetailLevel : uint8_t {
    kFull,     ///< Everything.
    kMinimal,  ///< What minimalOf() leaves, nothing that the network told.
};

/// The settings of one channel.
struct ChannelConfig {
    std::string name;                               ///< Identifies the channel.
    std::string type;                               ///< The name of its ChannelType.
    bool enabled = true;                            ///< Whether the channel sends.
    Severity min_severity = Severity::kInfo;        ///< The least serious alert that is sent.
    DetailLevel detail_level = DetailLevel::kFull;  ///< How much of an alert is sent.
    ChannelOptions options;                         ///< What the type needs, may hold secrets.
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

/// How a channel is doing. It never holds the options, which may be secrets.
struct ChannelStatus {
    std::string name;                          ///< The channel.
    std::string type;                          ///< The name of its ChannelType.
    bool enabled = true;                       ///< Whether the channel sends.
    Severity min_severity = Severity::kInfo;   ///< The least serious alert that is sent.
    size_t queued = 0;                         ///< Messages that wait for the channel.
    uint64_t sent = 0;                         ///< Messages that went out.
    uint64_t dropped = 0;                      ///< Messages that were given up.
    std::optional<TimePoint> last_success;     ///< When a message last went out.
    std::string last_error;                    ///< The last problem, without secrets.
    std::optional<TimePoint> last_error_time;  ///< When it happened.
    TestState test_state = TestState::kNone;   ///< How the last test message went.
    std::string test_error;                    ///< Why it failed, without secrets.
};

/// Writes every alert to the system log and sends it to the configured channels.
///
/// The log line is written whatever the channels are. While the notifications are muted, the
/// channels get nothing. A message passes a channel when the highest severity of its alert
/// reaches the minimum of the channel, and the priority of the log line follows the current
/// severity. A channel of the minimal detail level sends what minimalOf() leaves of the message.
/// The ChannelType of the channel renders the message once, when it is queued. A channel keeps a
/// queue of 100 messages and sends one at a time. A rate limit waits for the time that the
/// delivery gives, up to an hour, and tries again, and does not change the backoff of the errors.
/// A failure that may pass is tried again after 30 seconds, doubled each time up to 15 minutes,
/// with no limit of attempts. A failure that does not is a wrong configuration: the message is
/// dropped and the problem recorded. A full queue drops its oldest message.
///
/// A test message goes out at once, on its own delivery, whatever the queue and the waits of the
/// channel are. It is tried once, and its outcome is kept apart from the alerts: it changes the
/// counters and the last success or error of the channel no more than a log line does.
///
/// The channel types are the four webhook types and those that plugins add. Until configure() is
/// called for the first time, which the daemon does after the modules started and so after the
/// plugins added their types, the notifications are kept (the latest 100) and then given to the
/// channels.
///
/// The HttpTransport and the timers must outlive the Notifier. A module that added a type removes
/// it before it is unloaded.
class Notifier {
  public:
    /// The most messages that a channel keeps, and the most notifications that are kept until the
    /// first configure().
    static constexpr size_t kMaxQueue = 100;
    /// The wait after the first failure.
    static constexpr Duration kInitialBackoff = std::chrono::seconds{30};
    /// The longest wait after failures.
    static constexpr Duration kMaxBackoff = std::chrono::minutes{15};
    /// The longest wait that a rate limit may ask for.
    static constexpr Duration kMaxRateLimitWait = std::chrono::hours{1};
    /// The shortest wait after a rate limit, whatever the delivery asks for.
    static constexpr Duration kMinRateLimitWait = std::chrono::milliseconds{100};

    /// Writes a line to the system log with a priority.
    using SyslogWriter = std::function<void(int priority, const std::string& line)>;
    /// Tells whether the notifications are muted now.
    using MutedFn = std::function<bool()>;

    /// Creates a notifier without channels.
    /// @param clock Gives the times of the status.
    /// @param timers Creates the timers for the waits.
    /// @param http Sends the requests of the webhook types.
    /// @param syslog Writes the log line of every alert.
    /// @param muted Tells whether the notifications are muted, never if empty.
    Notifier(const Clock& clock, TimerFactory& timers, HttpTransport& http, SyslogWriter syslog,
             MutedFn muted = {});

    Notifier(const Notifier&) = delete;
    Notifier& operator=(const Notifier&) = delete;
    ~Notifier();

    /// Adds @p type, which must outlive its registration. Returns false and changes nothing if a
    /// type of that name exists.
    bool addType(ChannelType& type);

    /// Removes the type called @p name, if there is one, and destroys its channels with their
    /// queued messages, deliveries, tests and timers, so that no code of the type runs
    /// afterwards. They come back with the next configure() if the type is added again.
    void removeType(std::string_view name);

    /// Sets the channels and returns the warnings, each starting with `notifier <name>: `. A
    /// channel of an unknown type, or whose options the type refuses, is ignored with a warning.
    ///
    /// A channel with the same name, type and options as before keeps its queue, its health and
    /// its test, and takes the new minimum severity, detail level and switch. A new detail level
    /// drops the messages that wait and the one on its way, which were rendered with the old one.
    /// The other channels start anew, and the ones that are gone have their delivery cancelled.
    /// The first call also hands the notifications that were kept to the channels, and logs a
    /// warning if some did not fit.
    std::vector<std::string> configure(std::vector<ChannelConfig> channels);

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

    /// Returns the type called @p name, or nullptr.
    ChannelType* findType(std::string_view name) const;

    /// Returns the names of the types, sorted and separated by commas.
    std::string typeNames() const;

    /// Hands @p notification to the channels that it passes.
    void deliverToChannels(const Notification& notification);

    const Clock& clock_;    ///< Gives the times of the status.
    TimerFactory& timers_;  ///< Creates the timers.
    SyslogWriter syslog_;   ///< Writes the log lines.
    MutedFn muted_;         ///< Tells whether to send nothing.
    /// The webhook types, declared before the channels that use them.
    std::vector<std::unique_ptr<ChannelType>> builtin_types_;
    std::vector<ChannelType*> types_;                 ///< Every type, in the order of adding.
    std::vector<std::unique_ptr<Channel>> channels_;  ///< In the order of the configuration.
    bool configured_ = false;                         ///< Whether configure() was called.
    std::deque<Notification> kept_;                   ///< Notifications from before that call.
    uint64_t kept_dropped_ = 0;                       ///< Those that did not fit.
};

}  // namespace marmot
