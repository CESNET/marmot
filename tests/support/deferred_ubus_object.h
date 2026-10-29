#pragma once

#include <cstddef>
#include <expected>
#include <memory>
#include <string>
#include <vector>

#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot::test {

/// An object on the bus with a method (or several) that does not reply at once, like a server that
/// answers late or never.
///
/// UbusObject always replies before its handler returns. This one defers the reply of every call
/// with the raw API of libubus and keeps it until complete() sends it. The connection must outlive
/// the object, and calls that are still open when it is destroyed are dropped.
class DeferredUbusObject {
  public:
    /// Registers the object @p name with the method @p method, or returns why ubusd refused.
    static std::expected<std::unique_ptr<DeferredUbusObject>, std::string> add(
        UbusConnection& connection, const std::string& name, const std::string& method);

    /// Registers the object @p name with all the methods @p methods, which defer alike.
    static std::expected<std::unique_ptr<DeferredUbusObject>, std::string> add(
        UbusConnection& connection, const std::string& name, std::vector<std::string> methods);

    DeferredUbusObject(const DeferredUbusObject&) = delete;
    DeferredUbusObject& operator=(const DeferredUbusObject&) = delete;
    ~DeferredUbusObject();

    /// Returns how many calls arrived and have no reply yet.
    size_t pending() const;

    /// Answers the oldest call that is pending with @p reply and the status ok, or does nothing
    /// if none is.
    void complete(const BlobBuilder& reply);

  private:
    struct Impl;

    /// Takes over @p impl, which is registered.
    explicit DeferredUbusObject(std::unique_ptr<Impl> impl);

    std::unique_ptr<Impl> impl_;  ///< The C object and the deferred requests.
};

}  // namespace marmot::test
