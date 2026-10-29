#include "tests/support/notifying_ubus_object.h"

extern "C" {
#include <libubox/blob.h>
#include <libubus.h>
}

#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot::test {

/// The C object, which has no methods.
struct NotifyingUbusObject::Impl : ubus_object {
    /// Starts with an object that is not registered yet.
    Impl() : ubus_object{} {}

    ubus_context* owner = nullptr;   ///< The connection that serves the object.
    std::string object_name;         ///< Keeps the name that the C object points to.
    ubus_object_type object_type{};  ///< The type of the object.
};

NotifyingUbusObject::NotifyingUbusObject(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

NotifyingUbusObject::~NotifyingUbusObject() { ubus_remove_object(impl_->owner, impl_.get()); }

std::expected<std::unique_ptr<NotifyingUbusObject>, std::string> NotifyingUbusObject::add(
    UbusConnection& connection, const std::string& name) {
    auto impl = std::make_unique<Impl>();
    impl->owner = connection.context();
    impl->object_name = name;
    impl->object_type.name = impl->object_name.c_str();
    impl->name = impl->object_name.c_str();
    impl->type = &impl->object_type;
    if (ubus_add_object(impl->owner, impl.get()) != 0) {
        return std::unexpected("ubusd refused the object " + name);
    }
    return std::unique_ptr<NotifyingUbusObject>(new NotifyingUbusObject(std::move(impl)));
}

void NotifyingUbusObject::notify(std::string_view type, const BlobBuilder& data) {
    ubus_notify(impl_->owner, impl_.get(), std::string(type).c_str(),
                const_cast<blob_attr*>(data.head()), -1);
}

}  // namespace marmot::test
