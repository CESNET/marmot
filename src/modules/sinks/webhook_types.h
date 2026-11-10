#pragma once

#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <string_view>

#include "modules/sinks/channel.h"
#include "modules/sinks/notification.h"
#include "openwrt/http_client.h"

namespace marmot {

/// The channel types that post JSON to a webhook: `discord`, `webhook`, `slack` and `mattermost`.
///
/// The option `url` is the only one, exactly one value, an https:// address with a host. A
/// webhook or Mattermost may also have an http:// one, since such a receiver is often in the
/// local network. The URL holds a secret. A 2xx answer is a delivery, a 429 a rate limit (for the
/// time of `retry_after` of the body or of the `Retry-After` header), no answer or a 5xx a retry,
/// and any other answer a drop. The errors are the status code or the error of the transport,
/// which has no URL.
class WebhookType final : public ChannelType {
  public:
    /// The services that a webhook may go to.
    enum class Kind : uint8_t {
        kDiscord,     ///< A message through a Discord webhook.
        kWebhook,     ///< The JSON of Marmot to any HTTP receiver, see renderWebhook().
        kSlack,       ///< A message through a Slack webhook.
        kMattermost,  ///< A message through a Mattermost webhook.
    };

    /// Creates the type for @p kind, which sends its requests with @p http. The transport must
    /// outlive the type.
    WebhookType(Kind kind, HttpTransport& http);

    std::string_view name() const override;
    std::expected<void, std::string> check(const ChannelOptions& options) const override;
    std::string render(const ChannelOptions& options, const Notification& notification) override;
    std::unique_ptr<Delivery> deliver(const ChannelOptions& options, const std::string& message,
                                      Callback callback) override;

  private:
    Kind kind_;            ///< The service.
    HttpTransport& http_;  ///< Sends the requests.
};

}  // namespace marmot
