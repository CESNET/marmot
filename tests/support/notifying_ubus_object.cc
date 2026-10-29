#include "tests/support/notifying_ubus_object.h"

extern "C" {
#include <libubox/blob.h>
#include <libubus.h>
#include <ubusmsg.h>
}

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot::test {

/// The C object and the handlers of its methods.
struct NotifyingUbusObject::Impl : ubus_object {
    /// Starts with an object that is not registered yet.
    Impl() : ubus_object{} {}

    /// Runs the handler of @p method and sends its reply.
    static int onCall(ubus_context* context, ubus_object* object, ubus_request_data* request,
                      const char* method, blob_attr* message) {
        Impl& self = *static_cast<Impl*>(object);
        const std::optional<BlobView> view = BlobView::parse(message);
        if (!view) {
            return UBUS_STATUS_INVALID_ARGUMENT;
        }
        for (UbusObject::Method& candidate : self.handlers) {
            if (candidate.name != method) {
                continue;
            }
            BlobBuilder reply;
            const UbusStatus status = candidate.handler(*view, reply);
            if (status != UbusStatus::kOk) {
                return status == UbusStatus::kNotFound ? UBUS_STATUS_NOT_FOUND
                                                       : UBUS_STATUS_UNKNOWN_ERROR;
            }
            return ubus_send_reply(context, request, const_cast<blob_attr*>(reply.head()));
        }
        return UBUS_STATUS_METHOD_NOT_FOUND;
    }

    ubus_context* owner = nullptr;             ///< The connection that serves the object.
    std::string object_name;                   ///< Keeps the name that the C object points to.
    ubus_object_type object_type{};            ///< The type of the object.
    std::vector<UbusObject::Method> handlers;  ///< The methods, looked up by name in onCall().
    std::vector<ubus_method> table;            ///< What libubus announces.
};

NotifyingUbusObject::NotifyingUbusObject(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

NotifyingUbusObject::~NotifyingUbusObject() { ubus_remove_object(impl_->owner, impl_.get()); }

std::expected<std::unique_ptr<NotifyingUbusObject>, std::string> NotifyingUbusObject::add(
    UbusConnection& connection, const std::string& name, std::vector<UbusObject::Method> methods) {
    auto impl = std::make_unique<Impl>();
    impl->owner = connection.context();
    impl->object_name = name;
    impl->handlers = std::move(methods);
    for (const UbusObject::Method& method : impl->handlers) {
        ubus_method entry{};
        entry.name = method.name.c_str();
        entry.handler = &Impl::onCall;
        impl->table.push_back(entry);
    }
    const int count = static_cast<int>(impl->table.size());
    impl->object_type.name = impl->object_name.c_str();
    impl->object_type.methods = impl->table.data();
    impl->object_type.n_methods = count;
    impl->methods = impl->table.data();
    impl->n_methods = count;
    impl->name = impl->object_name.c_str();
    impl->type = &impl->object_type;
    if (ubus_add_object(impl->owner, impl.get()) != 0) {
        return std::unexpected("ubusd refused the object " + name);
    }
    return std::unique_ptr<NotifyingUbusObject>(new NotifyingUbusObject(std::move(impl)));
}

bool NotifyingUbusObject::hasSubscribers() const { return impl_->has_subscribers; }

void NotifyingUbusObject::notify(std::string_view type, const BlobBuilder& data) {
    ubus_notify(impl_->owner, impl_.get(), std::string(type).c_str(),
                const_cast<blob_attr*>(data.head()), -1);
}

}  // namespace marmot::test
