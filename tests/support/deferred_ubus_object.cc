#include "tests/support/deferred_ubus_object.h"

extern "C" {
#include <libubox/blob.h>
#include <libubus.h>
#include <ubusmsg.h>
}

#include <cstddef>
#include <deque>
#include <expected>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot::test {

/// The C object and the requests that wait for their reply.
///
/// It derives from ubus_object, so that the C handler can get back to this struct.
struct DeferredUbusObject::Impl : ubus_object {
    /// Starts with an object that is not registered yet.
    Impl() : ubus_object{} {}

    /// Defers the reply of the call.
    static int onCall(ubus_context* context, ubus_object* object, ubus_request_data* request,
                      const char* /*method*/, blob_attr* /*message*/) {
        Impl& self = *static_cast<Impl*>(object);
        auto& deferred = self.waiting.emplace_back(std::make_unique<ubus_request_data>());
        ubus_defer_request(context, request, deferred.get());
        return 0;
    }

    ubus_context* owner = nullptr;          ///< The connection that serves the object.
    std::string object_name;                ///< Keeps the name that the C object points to.
    std::vector<std::string> method_names;  ///< Keeps the names that the C methods point to.
    std::vector<ubus_method> table;         ///< The methods.
    ubus_object_type object_type{};         ///< The type of the object.
    std::deque<std::unique_ptr<ubus_request_data>> waiting;  ///< Calls without a reply.
};

DeferredUbusObject::DeferredUbusObject(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

DeferredUbusObject::~DeferredUbusObject() { ubus_remove_object(impl_->owner, impl_.get()); }

std::expected<std::unique_ptr<DeferredUbusObject>, std::string> DeferredUbusObject::add(
    UbusConnection& connection, const std::string& name, const std::string& method) {
    return add(connection, name, std::vector<std::string>{method});
}

std::expected<std::unique_ptr<DeferredUbusObject>, std::string> DeferredUbusObject::add(
    UbusConnection& connection, const std::string& name, std::vector<std::string> methods) {
    auto impl = std::make_unique<Impl>();
    impl->owner = connection.context();
    impl->object_name = name;
    impl->method_names = std::move(methods);
    for (const std::string& method : impl->method_names) {
        ubus_method entry{};
        entry.name = method.c_str();
        entry.handler = &Impl::onCall;
        impl->table.push_back(entry);
    }
    const int count = static_cast<int>(impl->table.size());
    impl->object_type.name = impl->object_name.c_str();
    impl->object_type.methods = impl->table.data();
    impl->object_type.n_methods = count;
    impl->name = impl->object_name.c_str();
    impl->type = &impl->object_type;
    impl->methods = impl->table.data();
    impl->n_methods = count;
    if (ubus_add_object(impl->owner, impl.get()) != 0) {
        return std::unexpected("ubusd refused the object " + name);
    }
    return std::unique_ptr<DeferredUbusObject>(new DeferredUbusObject(std::move(impl)));
}

size_t DeferredUbusObject::pending() const { return impl_->waiting.size(); }

void DeferredUbusObject::complete(const BlobBuilder& reply) {
    if (impl_->waiting.empty()) {
        return;
    }
    ubus_request_data& request = *impl_->waiting.front();
    ubus_send_reply(impl_->owner, &request, const_cast<blob_attr*>(reply.head()));
    ubus_complete_deferred_request(impl_->owner, &request, UBUS_STATUS_OK);
    impl_->waiting.pop_front();
}

}  // namespace marmot::test
