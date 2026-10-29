#pragma once

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "core/clock.h"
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
    kTimeout,           ///< The call got no reply in time.
    kUnknownError,      ///< Anything else.
};

class UbusCall;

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

    /// Receives the end of a call: how it ended and the reply, an empty table if there was none.
    /// The reply is valid only during the callback. The callback may destroy its UbusCall.
    using CallCallback = std::move_only_function<void(UbusStatus, const BlobView&)>;

    /// Calls @p method of @p object without waiting, and runs @p callback once when it ends.
    ///
    /// libubus has no deadline of its own, so a call that gets no reply within @p timeout is
    /// aborted and ends with kTimeout and an empty reply. The callback never runs before this
    /// function returns. Destroying the result before the callback ran cancels the call, and the
    /// callback does not run. The lookup of the object is synchronous and may run the callbacks of
    /// other pending calls.
    /// @return The pending call, or kNotFound if the object is not on the bus, or kUnknownError
    /// if the request could not be sent.
    std::expected<std::unique_ptr<UbusCall>, UbusStatus> call(const std::string& object,
                                                              std::string_view method,
                                                              const BlobBuilder& arguments,
                                                              Duration timeout,
                                                              CallCallback callback);

    /// Returns the libubus context, for the other wrappers and for tests.
    ubus_context* context() { return context_; }

  private:
    /// Wraps the connected @p context.
    explicit UbusConnection(ubus_context* context) : context_(context) {}

    ubus_context* context_;  ///< Owned, freed by the destructor.
};

/// A call that waits for its reply. Destroying it cancels the call.
///
/// It must be destroyed before the connection.
class UbusCall {
  public:
    UbusCall(const UbusCall&) = delete;
    UbusCall& operator=(const UbusCall&) = delete;

    /// Cancels the call if it is still pending.
    ~UbusCall();

  private:
    friend class UbusConnection;
    struct Impl;

    /// Takes over @p impl, whose request is sent.
    explicit UbusCall(std::unique_ptr<Impl> impl);

    std::unique_ptr<Impl> impl_;  ///< The C request and the callback behind it.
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

/// Receives the notifications of the ubus objects whose name matches, now and later.
///
/// The match is an exact object name, or a prefix when it ends with a dot (`hostapd.`). The
/// subscriber subscribes to every matching object that is on the bus when it is created and to
/// every one that appears afterwards (a daemon that restarts registers its objects again). An
/// object that goes away is dropped. Notifications are only read, they are never answered. At most
/// 64 objects are followed, the others are ignored.
///
/// The connection must outlive the subscriber, which must not be destroyed from its callback.
/// Destroying it unsubscribes from everything.
class UbusSubscriber {
  public:
    /// Receives a notification: the name of the object that sent it, the type of the notification
    /// and its data, which is valid only during the callback.
    using NotifyCallback = std::move_only_function<void(
        const std::string& object, std::string_view type, const BlobView& data)>;

    /// Starts following the objects that match @p match, or returns why it failed.
    static std::expected<std::unique_ptr<UbusSubscriber>, std::string> create(
        UbusConnection& connection, std::string match, NotifyCallback on_notify);

    UbusSubscriber(const UbusSubscriber&) = delete;
    UbusSubscriber& operator=(const UbusSubscriber&) = delete;
    ~UbusSubscriber();

    /// Returns the names of the objects that are followed now, sorted.
    std::vector<std::string> objects() const;

  private:
    struct Impl;

    /// Takes over @p impl, which is already listening.
    explicit UbusSubscriber(std::unique_ptr<Impl> impl);

    std::unique_ptr<Impl> impl_;  ///< The C subscribers and the event handler behind it.
};

}  // namespace marmot
