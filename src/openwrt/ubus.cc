#include "openwrt/ubus.h"

extern "C" {
#include <libubox/blob.h>
#include <libubox/blobmsg.h>
#include <libubox/uloop.h>
#include <libubus.h>
#include <ubusmsg.h>
}

#include <algorithm>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "openwrt/blob.h"

namespace marmot {

namespace {

/// Maps @p status to the code that libubus sends to the caller.
int toUbusCode(UbusStatus status) {
    switch (status) {
        case UbusStatus::kOk:
            return UBUS_STATUS_OK;
        case UbusStatus::kInvalidArgument:
            return UBUS_STATUS_INVALID_ARGUMENT;
        case UbusStatus::kNotFound:
            return UBUS_STATUS_NOT_FOUND;
        case UbusStatus::kPermissionDenied:
            return UBUS_STATUS_PERMISSION_DENIED;
        case UbusStatus::kNotSupported:
            return UBUS_STATUS_NOT_SUPPORTED;
        case UbusStatus::kTimeout:
            return UBUS_STATUS_TIMEOUT;
        case UbusStatus::kUnknownError:
            break;
    }
    return UBUS_STATUS_UNKNOWN_ERROR;
}

/// Maps the code @p code that a call ended with to the status that the caller sees.
UbusStatus fromUbusCode(int code) {
    switch (code) {
        case UBUS_STATUS_OK:
            return UbusStatus::kOk;
        case UBUS_STATUS_INVALID_ARGUMENT:
            return UbusStatus::kInvalidArgument;
        case UBUS_STATUS_NOT_FOUND:
        case UBUS_STATUS_METHOD_NOT_FOUND:
            return UbusStatus::kNotFound;
        case UBUS_STATUS_PERMISSION_DENIED:
            return UbusStatus::kPermissionDenied;
        case UBUS_STATUS_NOT_SUPPORTED:
            return UbusStatus::kNotSupported;
        case UBUS_STATUS_TIMEOUT:
            return UbusStatus::kTimeout;
        default:
            break;
    }
    return UbusStatus::kUnknownError;
}

/// The largest reply that is sent. ubusd drops a client that sends a message above 1 MiB, and
/// libubus then ends the loop, so a long reply must fail instead. The margin is for the headers.
constexpr size_t kMaxReplyBytes = (1U << 20) - 4096;

}  // namespace

std::expected<std::unique_ptr<UbusConnection>, std::string> UbusConnection::connect(
    const std::string& socket_path) {
    // libubus takes its default socket only for a null path.
    ubus_context* raw = ubus_connect(socket_path.empty() ? nullptr : socket_path.c_str());
    if (raw == nullptr) {
        return std::unexpected("cannot connect to ubus at " + socket_path);
    }
    ubus_add_uloop(raw);
    return std::unique_ptr<UbusConnection>(new UbusConnection(raw));
}

UbusConnection::~UbusConnection() { ubus_free(context_); }

/// The C request of a call, with the callback and the reply kept until the call ends.
///
/// It derives from ubus_request, so that the C callbacks can get back to this struct.
struct UbusCall::Impl : ubus_request {
    /// Starts with an empty request that is not sent yet.
    Impl() : ubus_request{} {}

    /// Keeps a copy of the reply, because the data of the callback is gone after it returns.
    static void onData(ubus_request* request, int /*type*/, blob_attr* message) {
        Impl& self = *static_cast<Impl*>(request);
        // Words, so that the copy is aligned like a blob.
        self.reply.assign((blob_pad_len(message) + 3) / 4, 0);
        std::memcpy(self.reply.data(), message, blob_pad_len(message));
    }

    /// Ends the call with the code that libubus reports.
    static void onComplete(ubus_request* request, int code) {
        Impl& self = *static_cast<Impl*>(request);
        uloop_timeout_cancel(&self.deadline);
        self.finish(fromUbusCode(code));
    }

    /// Ends the call that got no reply in time. Aborting sends nothing and runs no callback.
    static void onDeadline(uloop_timeout* timer) {
        Impl& self = *static_cast<Deadline*>(timer)->impl;
        ubus_abort_request(self.owner, &self);
        self.reply.clear();
        self.finish(UbusStatus::kTimeout);
    }

    /// Hands the reply to the callback, which may destroy the call.
    void finish(UbusStatus status) {
        finished = true;
        // Moved out, because the callback may destroy this struct and itself with it.
        UbusConnection::CallCallback done = std::move(callback);
        std::vector<uint32_t> data = std::move(reply);
        const blob_attr* head =
            data.empty() ? nullptr : reinterpret_cast<const blob_attr*>(data.data());
        std::optional<BlobView> view = BlobView::parse(head);
        if (!view) {
            // A reply that is not well formed counts as no reply.
            view = BlobView::parse(nullptr);
        }
        // An empty table always parses, the check only keeps the optional honest.
        if (view) {
            done(status, *view);
        }
    }

    /// The deadline timer, which knows its call so that the C callback can find it again.
    struct Deadline : uloop_timeout {
        Impl* impl = nullptr;  ///< The call that this timer belongs to.
    };

    ubus_context* owner = nullptr;          ///< Connection that the request was sent on.
    UbusConnection::CallCallback callback;  ///< Receives the end of the call.
    std::vector<uint32_t> reply;            ///< Copy of the reply data, empty if there was none.
    bool finished = false;  ///< Whether the call ended, so the request is not pending.
    Deadline deadline{};    ///< Ends the call with kTimeout if no reply comes.
};

UbusCall::UbusCall(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

UbusCall::~UbusCall() {
    uloop_timeout_cancel(&impl_->deadline);
    // Aborting does not run the completion callback.
    if (!impl_->finished) {
        ubus_abort_request(impl_->owner, impl_.get());
    }
}

std::expected<std::unique_ptr<UbusCall>, UbusStatus> UbusConnection::call(
    const std::string& object, std::string_view method, const BlobBuilder& arguments,
    Duration timeout, CallCallback callback) {
    uint32_t id = 0;
    if (ubus_lookup_id(context_, object.c_str(), &id) != 0) {
        return std::unexpected(UbusStatus::kNotFound);
    }
    auto impl = std::make_unique<UbusCall::Impl>();
    impl->owner = context_;
    impl->callback = std::move(callback);
    if (ubus_invoke_async(context_, id, std::string(method).c_str(),
                          const_cast<blob_attr*>(arguments.head()), impl.get()) != 0) {
        return std::unexpected(UbusStatus::kUnknownError);
    }
    // The invoke cleared the request, so the callbacks are set after it.
    impl->data_cb = &UbusCall::Impl::onData;
    impl->complete_cb = &UbusCall::Impl::onComplete;
    ubus_complete_request_async(context_, impl.get());
    impl->deadline.impl = impl.get();
    impl->deadline.cb = &UbusCall::Impl::onDeadline;
    const auto ms = std::chrono::ceil<std::chrono::milliseconds>(timeout).count();
    uloop_timeout_set(&impl->deadline, static_cast<int>(std::clamp<int64_t>(ms, 1, INT_MAX)));
    return std::unique_ptr<UbusCall>(new UbusCall(std::move(impl)));
}

/// The C object that libubus knows, together with everything it points to.
///
/// It derives from ubus_object, so that the C callback can get back from the object it receives
/// to this struct with a static_cast.
struct UbusObject::Impl : ubus_object {
    /// Starts with an empty object that is not registered yet.
    Impl() : ubus_object{} {}

    /// Serves one call: parses the request, runs the handler and sends the reply.
    static int onCall(ubus_context* context, ubus_object* object, ubus_request_data* request,
                      const char* method, blob_attr* message) {
        Impl& self = *static_cast<Impl*>(object);
        const std::optional<BlobView> view = BlobView::parse(message);
        if (!view) {
            return UBUS_STATUS_INVALID_ARGUMENT;
        }
        for (Method& candidate : self.handlers) {
            if (candidate.name != method) {
                continue;
            }
            BlobBuilder reply;
            const UbusStatus status = candidate.handler(*view, reply);
            if (blob_pad_len(reply.head()) > kMaxReplyBytes) {
                return UBUS_STATUS_UNKNOWN_ERROR;
            }
            // A failed call may still explain itself in its reply, which then comes before the
            // status.
            const bool has_reply = blobmsg_data_len(reply.head()) > 0;
            if (status != UbusStatus::kOk && !has_reply) {
                return toUbusCode(status);
            }
            const int sent =
                ubus_send_reply(context, request, const_cast<blob_attr*>(reply.head()));
            return status == UbusStatus::kOk ? sent : toUbusCode(status);
        }
        // Not reached while libubus checks the method name first, kept as a safety net.
        return UBUS_STATUS_METHOD_NOT_FOUND;
    }

    std::string object_name;         ///< Backing store of ubus_object::name and the type name.
    std::vector<Method> handlers;    ///< The handlers, looked up by name in onCall().
    std::vector<ubus_method> table;  ///< What libubus announces, names point into handlers.
    ubus_object_type type_info{};    ///< Describes table to ubusd.
    ubus_context* owner = nullptr;   ///< Connection that the object is registered on.
};

UbusObject::UbusObject(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

UbusObject::~UbusObject() {
    // Fails only when the connection is gone, and then ubusd dropped the object anyway.
    ubus_remove_object(impl_->owner, impl_.get());
}

std::expected<std::unique_ptr<UbusObject>, std::string> UbusObject::add(
    UbusConnection& connection, std::string name, std::vector<Method> methods) {
    auto impl = std::make_unique<Impl>();
    impl->object_name = std::move(name);
    impl->handlers = std::move(methods);
    impl->owner = connection.context();

    impl->table.reserve(impl->handlers.size());
    for (const Method& method : impl->handlers) {
        ubus_method entry{};
        entry.name = method.name.c_str();
        entry.handler = &Impl::onCall;
        impl->table.push_back(entry);
    }
    const int count = static_cast<int>(impl->table.size());
    impl->type_info.name = impl->object_name.c_str();
    impl->type_info.methods = impl->table.data();
    impl->type_info.n_methods = count;
    impl->name = impl->object_name.c_str();
    impl->type = &impl->type_info;
    impl->methods = impl->table.data();
    impl->n_methods = count;

    const int status = ubus_add_object(impl->owner, impl.get());
    if (status != 0) {
        return std::unexpected("cannot add ubus object " + impl->object_name + ": " +
                               ubus_strerror(status));
    }
    return std::unique_ptr<UbusObject>(new UbusObject(std::move(impl)));
}

}  // namespace marmot
