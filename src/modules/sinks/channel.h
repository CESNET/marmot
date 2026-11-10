#pragma once

#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "core/clock.h"
#include "modules/sinks/notification.h"

namespace marmot {

/// The options of a channel from its `notifier` section, by name. A list has several values.
///
/// They are what the section has besides `type`, `enabled`, `min_severity` and `detail_level`.
/// Some of them are secrets.
using ChannelOptions = std::map<std::string, std::vector<std::string>>;

/// How a delivery ended.
struct DeliveryResult {
    /// What the Notifier does next.
    enum class Outcome : uint8_t {
        kDelivered,    ///< The message went out.
        kRetry,        ///< A failure that may pass: the message is tried again after a backoff.
        kRateLimited,  ///< The receiver asks for a wait, see wait.
        kDropped,      ///< A failure that a retry does not fix: the message is given up.
    };

    Outcome outcome = Outcome::kDelivered;  ///< How it ended.
    /// Why it failed, empty if it was delivered. It is shown in the status, so it never holds
    /// credentials or text that the receiver supplied.
    std::string error;
    /// For kRateLimited, how long to wait, which should be positive. The Notifier keeps it between
    /// 100 ms and an hour.
    Duration wait{};
};

/// A message on its way. Destroying it cancels the delivery, and the callback does not run
/// afterwards.
class Delivery {
  public:
    Delivery(const Delivery&) = delete;
    Delivery& operator=(const Delivery&) = delete;
    virtual ~Delivery();

  protected:
    Delivery() = default;
};

/// A kind of channel, the value of the option `type` of a `notifier` section. The built-in ones
/// send to webhooks, a plugin may register more with Notifier::addType().
///
/// All calls come from the main loop and none may block. The type must outlive its registration.
class ChannelType {
  public:
    /// Receives the end of a delivery. The type calls it on a later turn of the loop, never from
    /// inside deliver(), exactly once unless the Delivery is destroyed first. It may destroy
    /// that Delivery.
    using Callback = std::move_only_function<void(DeliveryResult)>;

    ChannelType(const ChannelType&) = delete;
    ChannelType& operator=(const ChannelType&) = delete;
    virtual ~ChannelType();

    /// Returns the name, which is the value of `type` in the configuration.
    virtual std::string_view name() const = 0;

    /// Returns why @p options are wrong, as text that holds none of the values, because they
    /// may be secrets.
    virtual std::expected<void, std::string> check(const ChannelOptions& options) const = 0;

    /// Renders @p notification into the message that deliver() sends. It is called once when the
    /// message is queued, and a retry sends the same text.
    virtual std::string render(const ChannelOptions& options, const Notification& notification) = 0;

    /// Starts sending @p message to the channel with @p options.
    ///
    /// The callback is called asynchronously, never from inside this function, also if the
    /// delivery fails at once. Only options that check() accepted are passed.
    virtual std::unique_ptr<Delivery> deliver(const ChannelOptions& options,
                                              const std::string& message, Callback callback) = 0;

  protected:
    ChannelType() = default;
};

}  // namespace marmot
