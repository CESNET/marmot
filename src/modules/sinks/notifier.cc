#include "modules/sinks/notifier.h"

#include <sys/syslog.h>

#include <algorithm>
#include <cstdint>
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
#include "core/retry.h"
#include "core/timer.h"
#include "modules/sinks/channel.h"
#include "modules/sinks/notification.h"
#include "modules/sinks/renderers.h"
#include "modules/sinks/webhook_types.h"
#include "openwrt/http_client.h"

namespace marmot {

namespace {

/// The waits after failures and rate limits of a channel.
constexpr RetryPolicy kRetryPolicy{.initial = Notifier::kInitialBackoff,
                                   .max_backoff = Notifier::kMaxBackoff,
                                   .min_wait = Notifier::kMinRateLimitWait,
                                   .max_wait = Notifier::kMaxRateLimitWait};

}  // namespace

/// One channel with its queue and its health.
struct Notifier::Channel {
    /// Creates the channel for @p settings, which is of the type @p channel_type.
    Channel(Notifier& notifier, ChannelType& channel_type, ChannelConfig settings)
        : owner(notifier), type(channel_type), config(std::move(settings)) {}

    /// Returns the part of the status that the Notifier does not keep elsewhere.
    ChannelStatus status() const {
        return ChannelStatus{.name = config.name,
                             .type = config.type,
                             .enabled = config.enabled,
                             .min_severity = config.min_severity,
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

    /// Renders @p notification as the detail level of the channel allows.
    std::string render(const Notification& notification) {
        return type.render(config.options, config.detail_level == DetailLevel::kMinimal
                                               ? minimalOf(notification)
                                               : notification);
    }

    /// Queues @p notification and sends it unless another is on its way.
    void deliver(const Notification& notification) {
        if (queue.size() >= kMaxQueue) {
            // The oldest message that waits goes. The one in flight stays, so that a channel under
            // a burst of alerts still sends and no delivery is cancelled for a new one.
            queue.erase(queue.begin() + (request ? 1 : 0));
            ++dropped;
        }
        queue.push_back(render(notification));
        pump();
    }

    /// Sends the first message, unless one is on its way or the channel waits.
    void pump() {
        if (!config.enabled || request || waiting || queue.empty()) {
            return;
        }
        request = type.deliver(config.options, queue.front(),
                               [this](DeliveryResult result) { onResult(std::move(result)); });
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

    /// Handles the end of the delivery of the first message.
    void onResult(DeliveryResult result) {
        using Outcome = DeliveryResult::Outcome;
        request.reset();
        switch (result.outcome) {
            case Outcome::kDelivered:
                queue.pop_front();
                ++sent;
                last_success = owner.clock_.monotonicNow();
                backoff.reset();
                pump();
                break;
            case Outcome::kRateLimited:
                retryIn(backoff.afterRateLimit(result.wait));
                break;
            case Outcome::kRetry:
                fail(std::move(result.error));
                retryIn(backoff.afterFailure());
                break;
            case Outcome::kDropped:
                // Not for the receiver to fix and not worth another try.
                fail(result.error + ", the message was dropped");
                queue.pop_front();
                ++dropped;
                pump();
                break;
        }
    }

    /// Sends @p notification on a delivery of its own and keeps how it went.
    void startTest(const Notification& notification) {
        test_state = TestState::kSending;
        test_error.clear();
        test_request =
            type.deliver(config.options, render(notification),
                         [this](DeliveryResult result) { onTestResult(std::move(result)); });
    }

    /// Handles the end of the test delivery.
    void onTestResult(DeliveryResult result) {
        test_request.reset();
        if (result.outcome == DeliveryResult::Outcome::kDelivered) {
            test_state = TestState::kSent;
            return;
        }
        test_state = TestState::kFailed;
        test_error = std::move(result.error);
        if (result.outcome == DeliveryResult::Outcome::kRateLimited) {
            test_error += ", rate limited";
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

    /// Takes the switch, the minimum severity and the detail level of @p next, which has the
    /// name, type and options of the channel.
    void update(const ChannelConfig& next) {
        config.enabled = next.enabled;
        config.min_severity = next.min_severity;
        if (config.detail_level != next.detail_level) {
            // The messages that wait were rendered with the old level.
            discard();
        }
        config.detail_level = next.detail_level;
        if (!config.enabled) {
            stop();
        }
    }

    Notifier& owner;                           ///< The notifier that owns the channel.
    ChannelType& type;                         ///< Renders and sends, outlives the channel.
    ChannelConfig config;                      ///< The settings.
    std::deque<std::string> queue;             ///< The rendered messages that wait.
    std::unique_ptr<Delivery> request;         ///< The delivery of the first message, if any.
    std::unique_ptr<Delivery> test_request;    ///< The delivery of the test message, if any.
    TestState test_state = TestState::kNone;   ///< How the last test went.
    std::string test_error;                    ///< Why it failed.
    std::unique_ptr<Timer> timer;              ///< Ends a wait, created when first needed.
    bool waiting = false;                      ///< Whether the timer is running.
    RetryBackoff backoff{kRetryPolicy};        ///< The wait after the next failure.
    uint64_t sent = 0;                         ///< Messages that went out.
    uint64_t dropped = 0;                      ///< Messages that were given up.
    std::optional<TimePoint> last_success;     ///< When a message last went out.
    std::string last_error;                    ///< The last problem.
    std::optional<TimePoint> last_error_time;  ///< When it happened.
};

Notifier::Notifier(const Clock& clock, TimerFactory& timers, HttpTransport& http,
                   SyslogWriter syslog, MutedFn muted)
    : clock_(clock), timers_(timers), syslog_(std::move(syslog)), muted_(std::move(muted)) {
    for (const auto kind : {WebhookType::Kind::kDiscord, WebhookType::Kind::kWebhook,
                            WebhookType::Kind::kSlack, WebhookType::Kind::kMattermost}) {
        builtin_types_.push_back(std::make_unique<WebhookType>(kind, http));
        addType(*builtin_types_.back());
    }
}

Notifier::~Notifier() = default;

ChannelType* Notifier::findType(std::string_view name) const {
    const auto found =
        std::ranges::find_if(types_, [&](const ChannelType* type) { return type->name() == name; });
    return found == types_.end() ? nullptr : *found;
}

std::vector<std::string> Notifier::typeNames() const {
    std::vector<std::string> names;
    names.reserve(types_.size());
    std::ranges::transform(types_, std::back_inserter(names),
                           [](const ChannelType* type) { return std::string(type->name()); });
    std::ranges::sort(names);
    return names;
}

bool Notifier::addType(ChannelType& type) {
    if (findType(type.name()) != nullptr) {
        return false;
    }
    types_.push_back(&type);
    return true;
}

void Notifier::removeType(std::string_view name) {
    const ChannelType* type = findType(name);
    if (type == nullptr) {
        return;
    }
    std::erase_if(channels_,
                  [&](const std::unique_ptr<Channel>& channel) { return &channel->type == type; });
    std::erase(types_, type);
}

std::vector<std::string> Notifier::configure(std::vector<ChannelConfig> channels) {
    std::vector<std::string> warnings;
    std::vector<std::unique_ptr<Channel>> next;
    for (ChannelConfig& config : channels) {
        const std::string prefix = "notifier " + config.name + ": ";
        ChannelType* type = findType(config.type);
        if (type == nullptr) {
            std::string warning = prefix + "option type must be one of ";
            for (const std::string& name : typeNames()) {
                warning += name;
                warning += ", ";
            }
            warning += "ignored";
            warnings.push_back(std::move(warning));
            continue;
        }
        if (const auto valid = type->check(config.options); !valid) {
            warnings.push_back(prefix + valid.error() + ", channel ignored");
            continue;
        }
        const auto same = std::ranges::find_if(channels_, [&](const std::unique_ptr<Channel>& old) {
            return old != nullptr && old->config.name == config.name &&
                   old->config.type == config.type && old->config.options == config.options;
        });
        if (same == channels_.end()) {
            next.push_back(std::make_unique<Channel>(*this, *type, std::move(config)));
            continue;
        }
        (*same)->update(config);
        next.push_back(std::move(*same));
    }
    channels_ = std::move(next);
    if (!configured_) {
        configured_ = true;
        for (const Notification& notification : kept_) {
            deliverToChannels(notification);
        }
        kept_.clear();
        if (kept_dropped_ > 0) {
            syslog_(LOG_WARNING, std::to_string(kept_dropped_) +
                                     " notifications were dropped before the channels were "
                                     "configured");
        }
    }
    return warnings;
}

void Notifier::deliverToChannels(const Notification& notification) {
    for (const std::unique_ptr<Channel>& channel : channels_) {
        if (channel->config.enabled && notification.severity >= channel->config.min_severity) {
            channel->deliver(notification);
        }
    }
}

void Notifier::send(const Notification& notification) {
    syslog_(syslogPriority(notification.severity), renderSyslogLine(notification));
    if (muted_ && muted_()) {
        return;
    }
    if (!configured_) {
        if (kept_.size() >= kMaxQueue) {
            kept_.pop_front();
            ++kept_dropped_;
        }
        kept_.push_back(notification);
        return;
    }
    deliverToChannels(notification);
}

void Notifier::discard() {
    kept_.clear();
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
