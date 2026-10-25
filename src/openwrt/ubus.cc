#include "openwrt/ubus.h"

extern "C" {
#include <libubox/blob.h>
#include <libubox/blobmsg.h>
#include <libubus.h>
#include <ubusmsg.h>
}

#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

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
        case UbusStatus::kUnknownError:
            break;
    }
    return UBUS_STATUS_UNKNOWN_ERROR;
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
