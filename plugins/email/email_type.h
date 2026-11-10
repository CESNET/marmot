#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include "core/clock.h"
#include "core/random_id.h"
#include "modules/sinks/channel.h"
#include "modules/sinks/notification.h"

namespace marmot::email {

/// The channel type `email`: a notification is a message to one or more addresses through a
/// server that is reached with STARTTLS or TLS and needs a login.
///
/// The options are `server` (a host name, no address), `security` (`starttls`, the default,
/// or `tls`), `port` (1 to 65535, by default 587 for STARTTLS and 465 for TLS), `username`,
/// `password`, `from` (one address) and `to` (1 to 10 addresses). Each is given once, `to` as a
/// list. A plain connection and a server without a login are not supported.
///
/// The message is rendered when it is queued, with the Date and the Message-ID of that time, so
/// that every try sends the same message. It is sent by the helper marmot-smtp in a process of its
/// own (see SmtpSession), which the type starts with the request on its standard input.
class EmailType final : public ChannelType {
  public:
    /// The helper as the package installs it.
    static constexpr const char* kDefaultHelper = "/usr/libexec/marmot-smtp";
    /// The most recipients.
    static constexpr size_t kMaxRecipients = 10;

    /// Creates the type. @p clock tells whether and when to date a message, @p helper is the
    /// program that sends it (a path), and @p ids gives the random part of a Message-ID.
    explicit EmailType(const Clock& clock, std::string helper = kDefaultHelper,
                       std::function<uint64_t()> ids = randomId);

    std::string_view name() const override;
    std::expected<void, std::string> check(const ChannelOptions& options) const override;
    std::string render(const ChannelOptions& options, const Notification& notification) override;
    std::unique_ptr<Delivery> deliver(const ChannelOptions& options, const std::string& message,
                                      Callback callback) override;

  private:
    const Clock& clock_;             ///< Gives the time of the Date header.
    std::string helper_;             ///< The program that sends a message.
    std::function<uint64_t()> ids_;  ///< Gives the random numbers of the Message-ID.
};

}  // namespace marmot::email
