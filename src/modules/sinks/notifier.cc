#include "modules/sinks/notifier.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "core/timer.h"
#include "modules/sinks/notification.h"
#include "modules/sinks/renderers.h"
#include "openwrt/http_client.h"

namespace marmot {

namespace {

/// Reads the number of seconds at the start of @p text, if it is a positive number.
std::optional<double> secondsIn(const std::string& text) {
    char* end = nullptr;
    const double value = std::strtod(text.c_str(), &end);
    if (end == text.c_str() || !(value > 0.0)) {
        return std::nullopt;
    }
    return value;
}

/// Returns how long a rate limited request waits: `retry_after` of the body, in seconds that
/// may have a fraction, or else the `Retry-After` header.
///
/// The body is searched as text, because BlobView reads no floating point number.
Duration rateLimitWait(const HttpResponse& response) {
    std::optional<double> seconds;
    const size_t key = response.body.find("\"retry_after\"");
    if (key != std::string::npos) {
        const size_t colon = response.body.find(':', key);
        if (colon != std::string::npos) {
            seconds = secondsIn(response.body.substr(colon + 1));
        }
    }
    if (!seconds) {
        seconds = secondsIn(response.retry_after);
    }
    if (!seconds) {
        return Notifier::kDefaultRateLimitWait;
    }
    // Clamped as a number first, so that no value can overflow the conversion.
    const double longest = std::chrono::duration<double>(Notifier::kMaxRateLimitWait).count();
    const auto wait =
        std::chrono::ceil<Duration>(std::chrono::duration<double>(std::min(*seconds, longest)));
    return std::clamp(wait, Duration{std::chrono::milliseconds{100}}, Notifier::kMaxRateLimitWait);
}

/// Every channel type.
constexpr std::array kChannelTypes{ChannelType::kDiscord, ChannelType::kWebhook,
                                   ChannelType::kSlack, ChannelType::kMattermost};

/// Renders @p notification as the body of a request of a channel of @p type.
std::string render(ChannelType type, const Notification& notification) {
    switch (type) {
        case ChannelType::kDiscord:
            return renderDiscord(notification);
        case ChannelType::kWebhook:
            return renderWebhook(notification);
        case ChannelType::kSlack:
            return renderSlack(notification);
        case ChannelType::kMattermost:
            return renderMattermost(notification);
    }
    std::unreachable();
}

/// Returns whether @p url starts with @p scheme and has something after it.
bool hasScheme(std::string_view url, std::string_view scheme) {
    return url.starts_with(scheme) && url.size() > scheme.size();
}

}  // namespace

std::string_view channelTypeName(ChannelType type) {
    switch (type) {
        case ChannelType::kDiscord:
            return "discord";
        case ChannelType::kWebhook:
            return "webhook";
        case ChannelType::kSlack:
            return "slack";
        case ChannelType::kMattermost:
            return "mattermost";
    }
    std::unreachable();
}

std::optional<ChannelType> channelTypeFromName(std::string_view name) {
    const auto* const found = std::ranges::find(kChannelTypes, name, channelTypeName);
    if (found == kChannelTypes.end()) {
        return std::nullopt;
    }
    return *found;
}

bool validChannelUrl(ChannelType type, std::string_view url) {
    return hasScheme(url, "https://") ||
           ((type == ChannelType::kWebhook || type == ChannelType::kMattermost) &&
            hasScheme(url, "http://"));
}

/// One channel with its queue and its health.
struct Notifier::Channel {
    /// Creates the channel for @p config.
    Channel(Notifier& notifier, ChannelConfig settings)
        : owner(notifier), config(std::move(settings)) {}

    /// Returns the part of the status that the Notifier does not keep elsewhere.
    ChannelStatus status() const {
        return ChannelStatus{.name = config.name,
                             .type = config.type,
                             .enabled = config.enabled,
                             .min_severity = config.min_severity,
                             .credential_set = !config.url.empty(),
                             .queued = queue.size(),
                             .sent = sent,
                             .dropped = dropped,
                             .last_success = last_success,
                             .last_error = last_error,
                             .last_error_time = last_error_time,
                             .test_state = test_state,
                             .test_error = test_error};
    }

    /// Records a problem.
    void fail(std::string text) {
        last_error = std::move(text);
        last_error_time = owner.clock_.monotonicNow();
    }

    /// Returns @p notification as the detail level of the channel allows.
    Notification shown(const Notification& notification) const {
        return config.detail_level == DetailLevel::kMinimal ? minimalOf(notification)
                                                            : notification;
    }

    /// Queues @p notification and sends it unless another is on its way.
    void deliver(const Notification& notification) {
        if (queue.size() >= kMaxQueue) {
            // The oldest message that waits goes. The one in flight stays, so that a channel under
            // a burst of alerts still sends and no request is cancelled for a new one.
            queue.erase(queue.begin() + (request ? 1 : 0));
            ++dropped;
        }
        queue.push_back(render(config.type, shown(notification)));
        pump();
    }

    /// Sends the first message, unless one is on its way or the channel waits.
    void pump() {
        if (!config.enabled || request || waiting || queue.empty()) {
            return;
        }
        request =
            owner.http_.post(config.url, {{"Content-Type", "application/json"}}, queue.front(),
                             [this](HttpResult result) { onResult(std::move(result)); });
    }

    /// Waits @p delay and then sends again.
    void retryIn(Duration delay) {
        if (!timer) {
            timer = owner.timers_.create([this] {
                waiting = false;
                pump();
            });
        }
        waiting = true;
        timer->start(delay);
    }

    /// Handles the end of the request for the first message.
    void onResult(HttpResult result) {
        request.reset();
        if (result && result->status >= 200 && result->status < 300) {
            queue.pop_front();
            ++sent;
            last_success = owner.clock_.monotonicNow();
            backoff = kInitialBackoff;
            pump();
        } else if (result && result->status == 429) {
            retryIn(rateLimitWait(*result));
        } else if (!result || result->status >= 500) {
            fail(result ? "HTTP " + std::to_string(result->status) : result.error());
            retryIn(backoff);
            backoff = std::min(backoff * 2, kMaxBackoff);
        } else {
            // Not for the server to fix and not worth another try.
            fail("HTTP " + std::to_string(result->status) + ", the message was dropped");
            queue.pop_front();
            ++dropped;
            pump();
        }
    }

    /// Sends @p notification on a request of its own and keeps how it went.
    void startTest(const Notification& notification) {
        test_state = TestState::kSending;
        test_error.clear();
        test_request =
            owner.http_.post(config.url, {{"Content-Type", "application/json"}},
                             render(config.type, shown(notification)),
                             [this](HttpResult result) { onTestResult(std::move(result)); });
    }

    /// Handles the end of the test request.
    void onTestResult(HttpResult result) {
        test_request.reset();
        if (result && result->status >= 200 && result->status < 300) {
            test_state = TestState::kSent;
            return;
        }
        test_state = TestState::kFailed;
        if (!result) {
            test_error = result.error();
        } else {
            test_error = "HTTP " + std::to_string(result->status);
            if (result->status == 429) {
                test_error += ", rate limited";
            }
        }
    }

    /// Cancels the message on its way and forgets those that wait, with the wait for an error
    /// or a rate limit, so that the next message goes out at once.
    void discard() {
        request.reset();
        timer.reset();
        waiting = false;
        queue.clear();
    }

    /// Cancels what is on its way and forgets the queue and the test, for a channel that is
    /// switched off.
    void stop() {
        test_request.reset();
        test_state = TestState::kNone;
        test_error.clear();
        discard();
    }

    Notifier& owner;                            ///< The notifier that owns the channel.
    ChannelConfig config;                       ///< The settings.
    std::deque<std::string> queue;              ///< The bodies of the messages that wait.
    std::unique_ptr<HttpRequest> request;       ///< The request for the first message, if any.
    std::unique_ptr<HttpRequest> test_request;  ///< The request of the test message, if any.
    TestState test_state = TestState::kNone;    ///< How the last test went.
    std::string test_error;                     ///< Why it failed.
    std::unique_ptr<Timer> timer;               ///< Ends a wait, created when first needed.
    bool waiting = false;                       ///< Whether the timer is running.
    Duration backoff = kInitialBackoff;         ///< The wait after the next failure.
    uint64_t sent = 0;                          ///< Messages that went out.
    uint64_t dropped = 0;                       ///< Messages that were given up.
    std::optional<TimePoint> last_success;      ///< When a message last went out.
    std::string last_error;                     ///< The last problem.
    std::optional<TimePoint> last_error_time;   ///< When it happened.
};

Notifier::Notifier(const Clock& clock, TimerFactory& timers, HttpTransport& http,
                   SyslogWriter syslog, MutedFn muted)
    : clock_(clock),
      timers_(timers),
      http_(http),
      syslog_(std::move(syslog)),
      muted_(std::move(muted)) {}

Notifier::~Notifier() = default;

void Notifier::configure(std::vector<ChannelConfig> channels) {
    std::vector<std::unique_ptr<Channel>> next;
    for (ChannelConfig& config : channels) {
        const auto same = std::ranges::find_if(channels_, [&](const std::unique_ptr<Channel>& old) {
            return old != nullptr && old->config.name == config.name &&
                   old->config.type == config.type && old->config.url == config.url;
        });
        if (same == channels_.end()) {
            next.push_back(std::make_unique<Channel>(*this, std::move(config)));
            continue;
        }
        std::unique_ptr<Channel> kept = std::move(*same);
        kept->config.enabled = config.enabled;
        kept->config.min_severity = config.min_severity;
        if (kept->config.detail_level != config.detail_level) {
            // The messages that wait were rendered with the old level.
            kept->discard();
        }
        kept->config.detail_level = config.detail_level;
        if (!kept->config.enabled) {
            kept->stop();
        }
        next.push_back(std::move(kept));
    }
    channels_ = std::move(next);
}

void Notifier::send(const Notification& notification) {
    syslog_(syslogPriority(notification.severity), renderSyslogLine(notification));
    if (muted_ && muted_()) {
        return;
    }
    for (const std::unique_ptr<Channel>& channel : channels_) {
        if (channel->config.enabled && notification.peak >= channel->config.min_severity) {
            channel->deliver(notification);
        }
    }
}

void Notifier::discard() {
    for (const std::unique_ptr<Channel>& channel : channels_) {
        channel->discard();
    }
}

TestStart Notifier::test(const std::string& name, const Notification& notification) {
    const auto channel =
        std::ranges::find_if(channels_, [&](const std::unique_ptr<Channel>& other) {
            return other->config.name == name && other->config.enabled;
        });
    if (channel == channels_.end()) {
        return TestStart::kNoChannel;
    }
    if ((*channel)->test_request) {
        return TestStart::kBusy;
    }
    (*channel)->startTest(notification);
    return TestStart::kStarted;
}

std::vector<ChannelStatus> Notifier::status() const {
    std::vector<ChannelStatus> all;
    all.reserve(channels_.size());
    std::ranges::transform(
        channels_, std::back_inserter(all),
        [](const std::unique_ptr<Channel>& channel) { return channel->status(); });
    return all;
}

}  // namespace marmot
