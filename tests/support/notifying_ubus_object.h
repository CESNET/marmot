#pragma once

#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot::test {

/// An object on the bus that sends notifications to its subscribers, like dnsmasq or hostapd.
/// It has methods only if it is given some.
///
/// The connection must outlive the object. Destroying the object removes it from the bus.
class NotifyingUbusObject {
  public:
    /// Registers the object @p name with @p methods (none by default), or returns why ubusd
    /// refused. A method answers with the reply its handler fills. A status that is not ok fails
    /// the call, as not found for kNotFound and as an unknown error otherwise.
    static std::expected<std::unique_ptr<NotifyingUbusObject>, std::string> add(
        UbusConnection& connection, const std::string& name,
        std::vector<UbusObject::Method> methods = {});

    NotifyingUbusObject(const NotifyingUbusObject&) = delete;
    NotifyingUbusObject& operator=(const NotifyingUbusObject&) = delete;
    ~NotifyingUbusObject();

    /// Sends the notification @p type with @p data to the subscribers, without waiting for them.
    void notify(std::string_view type, const BlobBuilder& data);

    /// Tells whether anybody is subscribed to the object, so that a notification reaches someone.
    bool hasSubscribers() const;

  private:
    struct Impl;

    /// Takes over @p impl, which is registered.
    explicit NotifyingUbusObject(std::unique_ptr<Impl> impl);

    std::unique_ptr<Impl> impl_;  ///< The C object.
};

}  // namespace marmot::test
