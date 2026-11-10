#include "modules/sinks/webhook_types.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "modules/sinks/channel.h"
#include "modules/sinks/notification.h"
#include "modules/sinks/renderers.h"
#include "openwrt/http_client.h"

namespace marmot {

namespace {

/// The wait after a rate limit that does not say how long.
constexpr Duration kDefaultRateLimitWait = std::chrono::seconds{5};
/// The most seconds that are converted to a Duration, so that no value can overflow the
/// conversion. The Notifier cuts the wait to what it accepts.
constexpr double kMaxWaitSeconds = 86400.0;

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
        return kDefaultRateLimitWait;
    }
    return std::chrono::ceil<Duration>(
        std::chrono::duration<double>(std::min(*seconds, kMaxWaitSeconds)));
}

/// Returns whether @p url starts with @p scheme and has something after it.
bool hasScheme(std::string_view url, std::string_view scheme) {
    return url.starts_with(scheme) && url.size() > scheme.size();
}

/// Returns the URL of @p options, empty if there is none.
std::string urlOf(const ChannelOptions& options) {
    const auto found = options.find("url");
    return found == options.end() || found->second.empty() ? std::string() : found->second.front();
}

/// Turns the end of a request into the end of a delivery.
DeliveryResult resultOf(const HttpResult& result) {
    using Outcome = DeliveryResult::Outcome;
    if (!result) {
        return DeliveryResult{.outcome = Outcome::kRetry, .error = result.error(), .wait = {}};
    }
    const std::string error = "HTTP " + std::to_string(result->status);
    if (result->status >= 200 && result->status < 300) {
        return DeliveryResult{.outcome = Outcome::kDelivered, .error = "", .wait = {}};
    }
    if (result->status == 429) {
        return DeliveryResult{
            .outcome = Outcome::kRateLimited, .error = error, .wait = rateLimitWait(*result)};
    }
    if (result->status >= 500) {
        return DeliveryResult{.outcome = Outcome::kRetry, .error = error, .wait = {}};
    }
    // Not for the receiver to fix and not worth another try.
    return DeliveryResult{.outcome = Outcome::kDropped, .error = error, .wait = {}};
}

/// A delivery that is a request of the transport.
class WebhookDelivery final : public Delivery {
  public:
    /// Posts @p message to @p url with @p http and reports to @p callback.
    WebhookDelivery(HttpTransport& http, const std::string& url, std::string message,
                    ChannelType::Callback callback)
        : request_(http.post(url, {{"Content-Type", "application/json"}}, std::move(message),
                             [callback = std::move(callback)](HttpResult result) mutable {
                                 callback(resultOf(result));
                             })) {}

  private:
    std::unique_ptr<HttpRequest> request_;  ///< The request, cancelled with the delivery.
};

}  // namespace

WebhookType::WebhookType(Kind kind, HttpTransport& http) : kind_(kind), http_(http) {}

std::string_view WebhookType::name() const {
    switch (kind_) {
        case Kind::kDiscord:
            return "discord";
        case Kind::kWebhook:
            return "webhook";
        case Kind::kSlack:
            return "slack";
        case Kind::kMattermost:
            return "mattermost";
    }
    std::unreachable();
}

std::expected<void, std::string> WebhookType::check(const ChannelOptions& options) const {
    const auto found = options.find("url");
    // The message must not repeat the URL, which holds the token.
    if (found == options.end() || found->second.size() != 1) {
        return std::unexpected("option url must be set once");
    }
    const std::string_view url = found->second.front();
    const bool plain_allowed = kind_ == Kind::kWebhook || kind_ == Kind::kMattermost;
    if (!hasScheme(url, "https://") && !(plain_allowed && hasScheme(url, "http://"))) {
        return std::unexpected(
            "option url must be an https:// address (or http:// for webhook and mattermost)");
    }
    return {};
}

std::string WebhookType::render(const ChannelOptions& /*options*/,
                                const Notification& notification) {
    switch (kind_) {
        case Kind::kDiscord:
            return renderDiscord(notification);
        case Kind::kWebhook:
            return renderWebhook(notification);
        case Kind::kSlack:
            return renderSlack(notification);
        case Kind::kMattermost:
            return renderMattermost(notification);
    }
    std::unreachable();
}

std::unique_ptr<Delivery> WebhookType::deliver(const ChannelOptions& options,
                                               const std::string& message, Callback callback) {
    return std::make_unique<WebhookDelivery>(http_, urlOf(options), message, std::move(callback));
}

}  // namespace marmot
