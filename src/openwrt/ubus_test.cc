#include "openwrt/ubus.h"

extern "C" {
#include <libubox/blob.h>
#include <libubox/blobmsg.h>
#include <libubox/blobmsg_json.h>
#include <libubus.h>
#include <ubusmsg.h>
}

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "openwrt/blob.h"
#include "openwrt/uloop.h"
#include "tests/support/deferred_ubus_object.h"
#include "tests/support/notifying_ubus_object.h"
#include "tests/support/private_ubusd.h"
#include "tests/support/run_loop.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

/// Name of the object that the tests register.
constexpr const char* kObject = "marmot.test";

/// What a call returned: the ubus status and the reply as JSON.
struct Reply {
    int status = -1;   ///< UBUS_STATUS_*, -1 while the call is running.
    std::string json;  ///< Reply of the method, empty if there was none.
};

/// Receives the reply data of a call.
void onData(ubus_request* request, int /*type*/, blob_attr* message) {
    char* json = blobmsg_format_json(message, true);
    static_cast<Reply*>(request->priv)->json = json;
    free(json);
}

/// Receives the end of a call.
void onComplete(ubus_request* request, int status) {
    static_cast<Reply*>(request->priv)->status = status;
}

/// A private ubusd with a server and a client connection, all on one loop.
struct Env {
    /// Starts everything, or returns why it failed. Call only if ubusd is available.
    static std::expected<std::unique_ptr<Env>, std::string> create() {
        auto env = std::make_unique<Env>();
        auto loop = Uloop::create();
        auto ubusd = test::PrivateUbusd::start();
        if (!loop || !ubusd) {
            return std::unexpected(loop ? ubusd.error() : loop.error());
        }
        env->loop = std::move(*loop);
        env->ubusd = std::move(*ubusd);
        auto server = UbusConnection::connect(env->ubusd->socketPath());
        auto client = UbusConnection::connect(env->ubusd->socketPath());
        if (!server || !client) {
            return std::unexpected(server ? client.error() : server.error());
        }
        env->server = std::move(*server);
        env->client = std::move(*client);
        return env;
    }

    /// Calls @p method of the test object through the client and runs the loop until it ends.
    ///
    /// The server answers on the same thread, so the call has to be asynchronous.
    Reply call(const char* method, const BlobBuilder& arguments) const {
        return call(method, arguments.head());
    }

    /// Calls @p method with the raw message @p arguments, which need not be well formed.
    Reply call(const char* method, const blob_attr* arguments) const {
        Reply reply;
        uint32_t id = 0;
        ubus_context* context = client->context();
        reply.status = ubus_lookup_id(context, kObject, &id);
        if (reply.status != 0) {
            return reply;
        }
        ubus_request request{};
        reply.status =
            ubus_invoke_async(context, id, method, const_cast<blob_attr*>(arguments), &request);
        if (reply.status != 0) {
            return reply;
        }
        reply.status = -1;
        request.priv = &reply;
        request.data_cb = onData;
        request.complete_cb = onComplete;
        ubus_complete_request_async(context, &request);
        test::runUntil([&] { return reply.status != -1; });
        if (reply.status == -1) {
            ubus_abort_request(context, &request);
        }
        return reply;
    }

    std::unique_ptr<Uloop> loop;                ///< Lives longest.
    std::unique_ptr<test::PrivateUbusd> ubusd;  ///< The bus.
    std::unique_ptr<UbusConnection> server;     ///< Owns the objects of the test.
    std::unique_ptr<UbusConnection> client;     ///< Makes the calls.
};

/// The methods of the test object.
std::vector<UbusObject::Method> testMethods() {
    std::vector<UbusObject::Method> methods;
    methods.push_back({"echo", [](const BlobView& request, BlobBuilder& reply) {
                           const auto text = request.find("text");
                           const auto count = request.find("n");
                           if (!text || !text->asString() || !count || !count->asInt64()) {
                               return UbusStatus::kInvalidArgument;
                           }
                           reply.addString("text", text->asString().value_or(""));
                           reply.addInt64("n", count->asInt64().value_or(0) + 1);
                           reply.addBool("ok", true);
                           return UbusStatus::kOk;
                       }});
    methods.push_back({"missing", [](const BlobView& /*request*/, BlobBuilder& reply) {
                           reply.addString("explanation", "yes");
                           return UbusStatus::kNotFound;
                       }});
    methods.push_back({"big", [](const BlobView& /*request*/, BlobBuilder& reply) {
                           reply.addString("data", std::string(1200000, 'x'));
                           return UbusStatus::kOk;
                       }});
    methods.push_back({"denied", [](const BlobView& /*request*/, BlobBuilder& /*reply*/) {
                           return UbusStatus::kPermissionDenied;
                       }});
    methods.push_back({"unsupported", [](const BlobView& /*request*/, BlobBuilder& /*reply*/) {
                           return UbusStatus::kNotSupported;
                       }});
    methods.push_back({"broken", [](const BlobView& /*request*/, BlobBuilder& /*reply*/) {
                           return UbusStatus::kUnknownError;
                       }});
    methods.push_back({"nested", [](const BlobView& /*request*/, BlobBuilder& reply) {
                           const auto list = reply.openArray("items");
                           reply.addInt64("", 1);
                           reply.addInt64("", 2);
                           return UbusStatus::kOk;
                       }});
    return methods;
}

/// Starts the environment of a test, and fails the test if ubusd does not work.
std::unique_ptr<Env> startEnv() {
    auto env = Env::create();
    if (!env) {
        FAIL(env.error());
    }
    return std::move(env).value_or(nullptr);
}

TEST_CASE("UbusObject answers a call with the reply of its handler", "[ubus]") {
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());

    const auto arguments = BlobBuilder::fromJson(R"({"text":"hi","n":41})");
    REQUIRE(arguments.has_value());
    const Reply reply = env->call("echo", *arguments);
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(reply.json == R"({"text":"hi","n":42,"ok":true})");

    const Reply nested = env->call("nested", BlobBuilder());
    CHECK(nested.status == UBUS_STATUS_OK);
    CHECK(nested.json == R"({"items":[1,2]})");
}

TEST_CASE("UbusObject rejects a request that the handler does not accept", "[ubus]") {
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());

    const Reply empty = env->call("echo", BlobBuilder());
    CHECK(empty.status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(empty.json.empty());

    const auto wrong_type = BlobBuilder::fromJson(R"({"text":5,"n":"x"})");
    REQUIRE(wrong_type.has_value());
    CHECK(env->call("echo", *wrong_type).status == UBUS_STATUS_INVALID_ARGUMENT);
}

TEST_CASE("UbusObject sends the reply of a failed call with its status", "[ubus]") {
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());

    const Reply missing = env->call("missing", BlobBuilder());
    CHECK(missing.status == UBUS_STATUS_NOT_FOUND);
    CHECK(missing.json == R"({"explanation":"yes"})");
}

TEST_CASE("UbusObject does not send a reply that ubusd would reject", "[ubus]") {
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());

    const Reply big = env->call("big", BlobBuilder());
    CHECK(big.status == UBUS_STATUS_UNKNOWN_ERROR);
    CHECK(big.json.empty());
    // The connection is still served.
    CHECK(env->call("nested", BlobBuilder()).status == UBUS_STATUS_OK);
}

TEST_CASE("UbusObject rejects a malformed request before the handler runs", "[ubus]") {
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());

    // A string member without its terminator.
    blob_buf message{};
    REQUIRE(blob_buf_init(&message, 0) == 0);
    blobmsg_add_field(&message, BLOBMSG_TYPE_STRING, "text", "abc", 3);
    CHECK(env->call("echo", message.head).status == UBUS_STATUS_INVALID_ARGUMENT);
    blob_buf_free(&message);
}

TEST_CASE("UbusObject::add reports a name that is taken", "[ubus]") {
    const auto env = startEnv();
    auto first = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(first.has_value());
    // A second process that serves the same name gets refused.
    auto second = UbusObject::add(*env->client, kObject, testMethods());
    CHECK(!second.has_value());
}

TEST_CASE("UbusObject passes every status of a handler to the caller", "[ubus]") {
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());
    CHECK(env->call("denied", BlobBuilder()).status == UBUS_STATUS_PERMISSION_DENIED);
    CHECK(env->call("unsupported", BlobBuilder()).status == UBUS_STATUS_NOT_SUPPORTED);
    CHECK(env->call("broken", BlobBuilder()).status == UBUS_STATUS_UNKNOWN_ERROR);
}

TEST_CASE("UbusObject refuses a method it does not have", "[ubus]") {
    // libubus rejects the name before the handler table is asked, so this is its answer.
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());
    CHECK(env->call("unknown", BlobBuilder()).status == UBUS_STATUS_METHOD_NOT_FOUND);
}

TEST_CASE("UbusObject leaves the bus when it is destroyed", "[ubus]") {
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());
    CHECK(env->call("nested", BlobBuilder()).status == UBUS_STATUS_OK);
    object->reset();
    CHECK(env->call("nested", BlobBuilder()).status == UBUS_STATUS_NOT_FOUND);
}

TEST_CASE("UbusConnection::call hands the reply to the callback", "[ubus]") {
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());

    bool done = false;
    UbusStatus status = UbusStatus::kUnknownError;
    std::string json;
    const auto arguments = BlobBuilder::fromJson(R"({"text":"hi","n":1})");
    REQUIRE(arguments.has_value());
    auto call = env->client->call(kObject, "echo", *arguments, seconds{5},
                                  [&](UbusStatus result, const BlobView& reply) {
                                      status = result;
                                      const auto text = reply.find("text");
                                      json = text ? text->asString().value_or("") : "";
                                      done = true;
                                  });
    REQUIRE(call.has_value());
    CHECK_FALSE(done);
    REQUIRE(test::runUntil([&] { return done; }));
    CHECK(status == UbusStatus::kOk);
    CHECK(json == "hi");
}

TEST_CASE("UbusConnection::call reports a failed call and an empty reply", "[ubus]") {
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());

    bool done = false;
    UbusStatus status = UbusStatus::kOk;
    auto call = env->client->call(kObject, "denied", BlobBuilder(), seconds{5},
                                  [&](UbusStatus result, const BlobView& reply) {
                                      status = result;
                                      CHECK(reply.children().empty());
                                      done = true;
                                  });
    REQUIRE(call.has_value());
    REQUIRE(test::runUntil([&] { return done; }));
    CHECK(status == UbusStatus::kPermissionDenied);
}

TEST_CASE("UbusConnection::call reports a missing object at once", "[ubus]") {
    const auto env = startEnv();
    bool called = false;
    const auto call = env->client->call(kObject, "echo", BlobBuilder(), seconds{5},
                                        [&](UbusStatus, const BlobView&) { called = true; });
    REQUIRE_FALSE(call.has_value());
    CHECK(call.error() == UbusStatus::kNotFound);
    CHECK_FALSE(called);
}

TEST_CASE("a destroyed UbusCall never calls back", "[ubus]") {
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());

    bool called = false;
    auto call = env->client->call(kObject, "nested", BlobBuilder(), seconds{5},
                                  [&](UbusStatus, const BlobView&) { called = true; });
    REQUIRE(call.has_value());
    call->reset();
    bool later = false;
    auto other = env->client->call(kObject, "nested", BlobBuilder(), seconds{5},
                                   [&](UbusStatus, const BlobView&) { later = true; });
    REQUIRE(other.has_value());
    REQUIRE(test::runUntil([&] { return later; }));
    CHECK_FALSE(called);
}

TEST_CASE("a UbusCall may be destroyed by its own callback", "[ubus]") {
    const auto env = startEnv();
    auto object = UbusObject::add(*env->server, kObject, testMethods());
    REQUIRE(object.has_value());

    bool done = false;
    std::unique_ptr<UbusCall> call;
    auto started = env->client->call(kObject, "nested", BlobBuilder(), seconds{5},
                                     [&](UbusStatus, const BlobView&) {
                                         call.reset();
                                         done = true;
                                     });
    REQUIRE(started.has_value());
    call = std::move(*started);
    REQUIRE(test::runUntil([&] { return done; }));
    CHECK(call == nullptr);
}

TEST_CASE("a call that gets no reply ends with kTimeout and an empty reply", "[ubus]") {
    const auto env = startEnv();
    auto object = test::DeferredUbusObject::add(*env->server, kObject, "late");
    REQUIRE(object.has_value());

    bool done = false;
    UbusStatus status = UbusStatus::kOk;
    std::unique_ptr<UbusCall> call;
    auto started = env->client->call(kObject, "late", BlobBuilder(), milliseconds{50},
                                     [&](UbusStatus result, const BlobView& reply) {
                                         status = result;
                                         CHECK(reply.children().empty());
                                         call.reset();
                                         done = true;
                                     });
    REQUIRE(started.has_value());
    call = std::move(*started);
    REQUIRE(test::runUntil([&] { return done; }));
    CHECK(status == UbusStatus::kTimeout);
    CHECK(call == nullptr);
}

TEST_CASE("destroying a call before its deadline cancels the deadline", "[ubus]") {
    const auto env = startEnv();
    auto object = test::DeferredUbusObject::add(*env->server, kObject, "late");
    REQUIRE(object.has_value());

    int calls = 0;
    auto call = env->client->call(kObject, "late", BlobBuilder(), milliseconds{30},
                                  [&](UbusStatus, const BlobView&) { ++calls; });
    REQUIRE(call.has_value());
    call->reset();
    test::runFor(milliseconds{150});
    CHECK(calls == 0);
}

TEST_CASE("a reply before the deadline cancels it", "[ubus]") {
    const auto env = startEnv();
    auto object = test::DeferredUbusObject::add(*env->server, kObject, "late");
    REQUIRE(object.has_value());

    int calls = 0;
    bool done = false;
    UbusStatus status = UbusStatus::kUnknownError;
    auto call = env->client->call(kObject, "late", BlobBuilder(), milliseconds{500},
                                  [&](UbusStatus result, const BlobView&) {
                                      status = result;
                                      ++calls;
                                      done = true;
                                  });
    REQUIRE(call.has_value());
    REQUIRE(test::runUntil([&] { return (*object)->pending() != 0; }));
    REQUIRE((*object)->pending() == 1);
    (*object)->complete(BlobBuilder());
    REQUIRE(test::runUntil([&] { return done; }));
    // The deadline has passed by now, if the reply had not cancelled it.
    test::runFor(milliseconds{700});
    CHECK(status == UbusStatus::kOk);
    CHECK(calls == 1);
}

/// A notification as the test records it.
struct Notification {
    std::string object;  ///< Object that sent it.
    std::string type;    ///< Type of the notification.
    std::string json;    ///< Data of the notification.
};

/// Removes @p object and lets the loop deliver what that queued.
void removeAndSettle(std::unique_ptr<test::NotifyingUbusObject>& object) {
    object.reset();
    test::settleUbus();
}

/// Sends a notification with the number @p n from @p object.
void sendNumber(test::NotifyingUbusObject& object, const char* type, int64_t n) {
    BlobBuilder data;
    data.addInt64("n", n);
    object.notify(type, data);
}

TEST_CASE("UbusSubscriber receives the notifications of an object that exists", "[ubus]") {
    const auto env = startEnv();
    auto object = test::NotifyingUbusObject::add(*env->server, "marmot.sender");
    REQUIRE(object.has_value());
    std::vector<Notification> received;
    auto subscriber = UbusSubscriber::create(
        *env->client, "marmot.sender",
        [&](const std::string& name, std::string_view type, const BlobView& data) {
            received.push_back(
                {name, std::string(type), std::to_string(*data.find("n")->asInt64())});
        });
    REQUIRE(subscriber.has_value());

    sendNumber(**object, "first", 1);
    sendNumber(**object, "second", 2);
    REQUIRE(test::runUntil([&] { return received.size() == 2; }));
    CHECK(received[0].object == "marmot.sender");
    CHECK(received[0].type == "first");
    CHECK(received[0].json == "1");
    CHECK(received[1].type == "second");
    removeAndSettle(*object);
}

TEST_CASE("UbusSubscriber follows an object that appears later and comes back", "[ubus]") {
    const auto env = startEnv();
    std::vector<Notification> received;
    auto subscriber = UbusSubscriber::create(
        *env->client, "marmot.sender",
        [&](const std::string& name, std::string_view type, const BlobView& data) {
            received.push_back(
                {name, std::string(type), std::to_string(*data.find("n")->asInt64())});
        });
    REQUIRE(subscriber.has_value());

    auto object = test::NotifyingUbusObject::add(*env->server, "marmot.sender");
    REQUIRE(object.has_value());
    test::runFor(milliseconds{100});
    sendNumber(**object, "late", 1);
    REQUIRE(test::runUntil([&] { return received.size() == 1; }));

    object->reset();
    test::runFor(milliseconds{100});
    object = test::NotifyingUbusObject::add(*env->server, "marmot.sender");
    REQUIRE(object.has_value());
    test::runFor(milliseconds{100});
    sendNumber(**object, "again", 2);
    REQUIRE(test::runUntil([&] { return received.size() == 2; }));
    CHECK(received[1].type == "again");
    removeAndSettle(*object);
}

TEST_CASE("UbusSubscriber drops the objects that left, so they do not use up its places",
          "[ubus]") {
    const auto env = startEnv();
    std::vector<Notification> received;
    auto subscriber = UbusSubscriber::create(
        *env->client, "marmot.sender",
        [&](const std::string& name, std::string_view type, const BlobView& data) {
            received.push_back(
                {name, std::string(type), std::to_string(*data.find("n")->asInt64())});
        });
    REQUIRE(subscriber.has_value());
    // More arrivals than the 64 objects that are followed at most, one after the other.
    for (size_t i = 0; i < 70; ++i) {
        auto object = test::NotifyingUbusObject::add(*env->server, "marmot.sender");
        REQUIRE(object.has_value());
        // The notification is repeated until the subscriber follows the new object.
        REQUIRE(test::runUntil([&] {
            sendNumber(**object, "again", 1);
            test::runFor(milliseconds{5});
            return received.size() > i;
        }));
        removeAndSettle(*object);
    }
}

TEST_CASE("UbusSubscriber tells the objects of a prefix apart", "[ubus]") {
    const auto env = startEnv();
    auto first = test::NotifyingUbusObject::add(*env->server, "marmot.ap.one");
    auto other = test::NotifyingUbusObject::add(*env->server, "marmot.other");
    REQUIRE(first.has_value());
    REQUIRE(other.has_value());
    std::vector<Notification> received;
    auto subscriber = UbusSubscriber::create(
        *env->client, "marmot.ap.",
        [&](const std::string& name, std::string_view type, const BlobView& data) {
            received.push_back(
                {name, std::string(type), std::to_string(*data.find("n")->asInt64())});
        });
    REQUIRE(subscriber.has_value());
    auto second = test::NotifyingUbusObject::add(*env->server, "marmot.ap.two");
    REQUIRE(second.has_value());
    test::runFor(milliseconds{100});

    sendNumber(**first, "a", 1);
    sendNumber(**other, "ignored", 2);
    sendNumber(**second, "b", 3);
    REQUIRE(test::runUntil([&] { return received.size() == 2; }));
    test::runFor(milliseconds{100});
    REQUIRE(received.size() == 2);
    CHECK(received[0].object == "marmot.ap.one");
    CHECK(received[1].object == "marmot.ap.two");
    removeAndSettle(*first);
    removeAndSettle(*other);
    removeAndSettle(*second);
}

TEST_CASE("UbusSubscriber lists the objects that it follows", "[ubus]") {
    const auto env = startEnv();
    auto first = test::NotifyingUbusObject::add(*env->server, "marmot.ap.two");
    auto other = test::NotifyingUbusObject::add(*env->server, "marmot.other");
    REQUIRE(first.has_value());
    REQUIRE(other.has_value());
    auto subscriber = UbusSubscriber::create(
        *env->client, "marmot.ap.",
        [](const std::string& /*name*/, std::string_view /*type*/, const BlobView& /*data*/) {});
    REQUIRE(subscriber.has_value());
    auto second = test::NotifyingUbusObject::add(*env->server, "marmot.ap.one");
    REQUIRE(second.has_value());
    REQUIRE(test::runUntil([&] { return (*subscriber)->objects().size() == 2; }));
    CHECK((*subscriber)->objects() == std::vector<std::string>{"marmot.ap.one", "marmot.ap.two"});

    first->reset();
    REQUIRE(test::runUntil([&] { return (*subscriber)->objects().size() == 1; }));
    CHECK((*subscriber)->objects() == std::vector<std::string>{"marmot.ap.one"});
    removeAndSettle(*other);
    removeAndSettle(*second);
}

TEST_CASE("UbusSubscriber stops when it is destroyed", "[ubus]") {
    const auto env = startEnv();
    auto object = test::NotifyingUbusObject::add(*env->server, "marmot.sender");
    REQUIRE(object.has_value());
    int count = 0;
    auto subscriber =
        UbusSubscriber::create(*env->client, "marmot.sender",
                               [&](const std::string& /*name*/, std::string_view /*type*/,
                                   const BlobView& /*data*/) { ++count; });
    REQUIRE(subscriber.has_value());
    sendNumber(**object, "one", 1);
    REQUIRE(test::runUntil([&] { return count == 1; }));

    subscriber->reset();
    sendNumber(**object, "two", 2);
    test::runFor(milliseconds{100});
    CHECK(count == 1);
    removeAndSettle(*object);
}

TEST_CASE("the loop ends when ubusd goes away", "[ubus]") {
    auto env = startEnv();
    bool watchdog_fired = false;
    UloopTimerFactory timers;
    const auto watchdog = timers.create([&] {
        watchdog_fired = true;
        Uloop::stop();
    });
    watchdog->start(seconds{3});
    const auto killer = timers.create([&] { env->ubusd.reset(); });
    killer->start(milliseconds{50});

    Uloop::run();
    CHECK(!watchdog_fired);
}

TEST_CASE("UbusConnection reports a socket that nobody listens on", "[ubus]") {
    auto loop = Uloop::create();
    REQUIRE(loop.has_value());
    const auto connection = UbusConnection::connect("/nonexistent/ubus.sock");
    CHECK(!connection.has_value());
}

}  // namespace
}  // namespace marmot
