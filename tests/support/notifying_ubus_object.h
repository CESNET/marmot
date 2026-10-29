#pragma once

#include <expected>
#include <memory>
#include <string>
#include <string_view>

#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot::test {

/// An object on the bus without methods that sends notifications to its subscribers, like dnsmasq
/// or hostapd.
///
/// The connection must outlive the object. Destroying the object removes it from the bus.
class NotifyingUbusObject {
  public:
    /// Registers the object @p name, or returns why ubusd refused.
    static std::expected<std::unique_ptr<NotifyingUbusObject>, std::string> add(
        UbusConnection& connection, const std::string& name);

    NotifyingUbusObject(const NotifyingUbusObject&) = delete;
    NotifyingUbusObject& operator=(const NotifyingUbusObject&) = delete;
    ~NotifyingUbusObject();

    /// Sends the notification @p type with @p data to the subscribers, without waiting for them.
    void notify(std::string_view type, const BlobBuilder& data);

  private:
    struct Impl;

    /// Takes over @p impl, which is registered.
    explicit NotifyingUbusObject(std::unique_ptr<Impl> impl);

    std::unique_ptr<Impl> impl_;  ///< The C object.
};

}  // namespace marmot::test
