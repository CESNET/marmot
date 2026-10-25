#pragma once

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "openwrt/blob.h"
#include "openwrt/c_types.h"

namespace marmot {

/// How a ubus method ended, as the caller of the method sees it.
enum class UbusStatus : uint8_t {
    kOk,                ///< Success, the reply is sent.
    kInvalidArgument,   ///< A request argument is missing, has the wrong type or a bad value.
    kNotFound,          ///< The thing that the request names does not exist.
    kPermissionDenied,  ///< The request is not allowed.
    kNotSupported,      ///< The method cannot do this now.
    kUnknownError,      ///< Anything else.
};

/// A connection to ubusd, served by the uloop.
///
/// The Uloop must be created before and destroyed after the connection. Losing the connection
/// ends the loop (the default of libubus), so that the process can be restarted.
class UbusConnection {
  public:
    /// Connects to the ubusd that listens on @p socket_path, or returns why it failed.
    ///
    /// An empty path means the default socket of libubus.
    static std::expected<std::unique_ptr<UbusConnection>, std::string> connect(
        const std::string& socket_path);

    UbusConnection(const UbusConnection&) = delete;
    UbusConnection& operator=(const UbusConnection&) = delete;
    ~UbusConnection();

    /// Returns the libubus context, for the other wrappers and for tests.
    ubus_context* context() { return context_; }

  private:
    /// Wraps the connected @p context.
    explicit UbusConnection(ubus_context* context) : context_(context) {}

    ubus_context* context_;  ///< Owned, freed by the destructor.
};

/// An object on the bus with methods that C++ callables serve.
///
/// A call is answered before the handler returns, there are no deferred replies. The connection
/// must outlive the object. Destroying the object removes it from the bus.
class UbusObject {
  public:
    /// Handles one call. The request is a checked table. The content of @p reply goes to the
    /// caller, with the status after it, so that a failed call can say why: a handler that fails
    /// fills only an `error` member, informational, because the status code is what counts and
    /// some transports drop the data of a failed call. A reply of
    /// about 1 MiB or more is not sent, the caller gets kUnknownError, so handlers page their
    /// results.
    ///
    /// The request points into the receive buffer of libubus. It is valid only during the call
    /// and not across a synchronous ubus call made from the handler, which reuses the buffer.
    using Handler =
        std::move_only_function<UbusStatus(const BlobView& request, BlobBuilder& reply)>;

    /// A method of the object.
    struct Method {
        std::string name;  ///< Name that callers use.
        Handler handler;   ///< Called for every call of the method.
    };

    /// Registers the object @p name with @p methods, or returns why ubusd refused.
    static std::expected<std::unique_ptr<UbusObject>, std::string> add(UbusConnection& connection,
                                                                       std::string name,
                                                                       std::vector<Method> methods);

    UbusObject(const UbusObject&) = delete;
    UbusObject& operator=(const UbusObject&) = delete;
    ~UbusObject();

  private:
    struct Impl;

    /// Takes over @p impl, which is already registered.
    explicit UbusObject(std::unique_ptr<Impl> impl);

    std::unique_ptr<Impl> impl_;  ///< The registered C object and the handlers behind it.
};

}  // namespace marmot
