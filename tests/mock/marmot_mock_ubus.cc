// marmot-mock-ubus: registers the ubus objects of a scenario file and sends its notifications.
//
// Usage: marmot-mock-ubus [--ubus-socket PATH] SCENARIO.json
//
// The scenario is a JSON object. "objects" maps an object name to its methods, and each method to
// the reply that every call of it gets, whatever the request. A number "after_ms" in an object
// registers it that long after the start instead of at once. "notify" lists notifications:
// {"after_ms": 1000, "object": "dnsmasq", "type": "dhcp.ack", "data": {...}}. The after_ms of a
// notification counts from the first subscriber of its object (unlike a real daemon, which sends to
// nobody without one), so that it does not depend on how fast the listener subscribes. It waits
// for the object to be registered and to have a subscriber. The program runs until it is killed.
//
// A value that is not a table is no method, and an "after_ms" that is not a number is 0. What a
// reply or a "data" holds that blobmsg has no type for (null) or that is not a table ("data") is
// dropped.

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "core/timer.h"
#include "openwrt/blob.h"
#include "openwrt/file.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"
#include "tests/support/notifying_ubus_object.h"

namespace marmot {
namespace {

/// The longest scenario file that is read.
constexpr size_t kMaxScenarioBytes = size_t{1024} * 1024;

/// Adds the value @p value as the member @p name of @p out.
void copyValue(BlobBuilder& out, std::string_view name, const BlobView& value);

/// Adds the members or items of @p container to @p out.
void copyChildren(BlobBuilder& out, const BlobView& container) {
    for (const auto& [name, child] : container.children()) {
        copyValue(out, name, child);
    }
}

void copyValue(BlobBuilder& out, std::string_view name, const BlobView& value) {
    if (value.isTable()) {
        const auto table = out.openTable(name);
        copyChildren(out, value);
    } else if (value.isArray()) {
        const auto array = out.openArray(name);
        copyChildren(out, value);
    } else if (const auto text = value.asString()) {
        out.addString(name, *text);
    } else if (const auto flag = value.asBool()) {
        out.addBool(name, *flag);
    } else if (const auto number = value.asInt64()) {
        out.addInt64(name, *number);
    } else if (const auto real = value.asDouble()) {
        out.addDouble(name, *real);
    }
}

/// Returns the copy of the table @p table.
BlobBuilder copyOf(const BlobView& table) {
    BlobBuilder copy;
    copyChildren(copy, table);
    return copy;
}

/// Returns the number of milliseconds of the member "after_ms" of @p table, 0 if it has none.
int64_t delayOf(const BlobView& table) {
    const auto delay = table.find("after_ms");
    return delay ? delay->asInt64().value_or(0) : 0;
}

/// An object of the scenario.
struct ObjectSpec {
    std::string name;                         ///< The name on the bus.
    int64_t after_ms = 0;                     ///< When it is registered.
    std::vector<UbusObject::Method> methods;  ///< The methods with their fixed replies.
};

/// A notification of the scenario.
struct NotifySpec {
    int64_t after_ms = 0;  ///< How long after the first subscriber it is sent.
    std::string object;    ///< The object that sends it.
    std::string type;      ///< The type of the notification.
    BlobBuilder data;      ///< Its payload.
    bool waited = false;   ///< The object had a subscriber, and after_ms is running or over.
};

/// What the scenario file says.
struct Scenario {
    std::vector<ObjectSpec> objects;   ///< The objects to register.
    std::vector<NotifySpec> notifies;  ///< The notifications to send.
};

/// Reads the objects of the table @p objects into @p scenario, or says what is wrong.
std::expected<void, std::string> readObjects(const BlobView& objects, Scenario& scenario) {
    for (const auto& [name, object] : objects.children()) {
        if (!object.isTable()) {
            return std::unexpected("object " + std::string(name) + " is not a table");
        }
        ObjectSpec spec{.name = std::string(name), .after_ms = delayOf(object), .methods = {}};
        for (const auto& [method, reply] : object.children()) {
            if (method == "after_ms") {
                continue;
            }
            if (!reply.isTable()) {
                return std::unexpected("the reply of " + spec.name + " " + std::string(method) +
                                       " is not a table");
            }
            spec.methods.push_back(
                {std::string(method),
                 [fixed = copyOf(reply)](const BlobView& /*request*/, BlobBuilder& out) {
                     copyChildren(out, fixed.view());
                     return UbusStatus::kOk;
                 }});
        }
        scenario.objects.push_back(std::move(spec));
    }
    return {};
}

/// Reads the notifications of the array @p notifies into @p scenario, or says what is wrong.
std::expected<void, std::string> readNotifies(const BlobView& notifies, Scenario& scenario) {
    for (const auto& [index, entry] : notifies.children()) {
        const auto object = entry.find("object");
        const auto type = entry.find("type");
        const auto data = entry.find("data");
        if (!object || !type || !object->asString() || !type->asString()) {
            return std::unexpected("a notification needs an object and a type");
        }
        scenario.notifies.push_back(
            NotifySpec{.after_ms = delayOf(entry),
                       .object = std::string(object->asString().value_or("")),
                       .type = std::string(type->asString().value_or("")),
                       .data = data ? copyOf(*data) : BlobBuilder()});
    }
    return {};
}

/// Reads the scenario file at @p path, or says what is wrong.
std::expected<Scenario, std::string> readScenario(const std::string& path) {
    const auto text = readFile(path, kMaxScenarioBytes);
    if (!text) {
        return std::unexpected("cannot read " + path);
    }
    const auto root = BlobBuilder::fromJson(*text);
    if (!root) {
        return std::unexpected(path + " is not valid JSON: " + root.error());
    }
    Scenario scenario;
    if (const auto objects = root->view().find("objects")) {
        if (const auto read = readObjects(*objects, scenario); !read) {
            return std::unexpected(read.error());
        }
    }
    if (const auto notifies = root->view().find("notify")) {
        if (const auto read = readNotifies(*notifies, scenario); !read) {
            return std::unexpected(read.error());
        }
    }
    return scenario;
}

/// The registered objects and the timers that register them late and send the notifications.
class Mock {
  public:
    /// How long a notification waits for a subscriber before it asks again.
    static constexpr std::chrono::milliseconds kRetry{100};

    /// Serves @p scenario on @p connection.
    Mock(UbusConnection& connection, Scenario scenario)
        : connection_(connection), scenario_(std::move(scenario)) {
        // The vectors do not change from here on, so the timers can point into them.
        for (ObjectSpec& object : scenario_.objects) {
            arm(object.after_ms, [this, &object] { registerObject(object); });
        }
        for (NotifySpec& notify : scenario_.notifies) {
            const size_t slot = timers_.size();
            timers_.push_back(factory_.create([this, &notify, slot] { send(notify, slot); }));
            timers_.back()->start(std::chrono::milliseconds{0});
        }
    }

  private:
    /// Runs @p action after @p after_ms, at once if that is 0.
    template <typename Action>
    void arm(int64_t after_ms, Action action) {
        if (after_ms <= 0) {
            action();
            return;
        }
        timers_.push_back(factory_.create(std::move(action)));
        timers_.back()->start(std::chrono::milliseconds{after_ms});
    }

    /// Puts @p spec on the bus.
    void registerObject(ObjectSpec& spec) {
        auto object =
            test::NotifyingUbusObject::add(connection_, spec.name, std::move(spec.methods));
        if (!object) {
            std::fprintf(stderr, "marmot-mock-ubus: %s\n", object.error().c_str());
            return;
        }
        objects_[spec.name] = std::move(*object);
    }

    /// Waits with the timer @p slot until the object of @p spec is on the bus and has a subscriber,
    /// then for its after_ms, then sends it.
    void send(NotifySpec& spec, size_t slot) {
        const auto object = objects_.find(spec.object);
        if (object == objects_.end() || !object->second->hasSubscribers()) {
            timers_[slot]->start(kRetry);
        } else if (!spec.waited && spec.after_ms > 0) {
            spec.waited = true;
            timers_[slot]->start(std::chrono::milliseconds{spec.after_ms});
        } else {
            object->second->notify(spec.type, spec.data);
        }
    }

    UbusConnection& connection_;  ///< Serves the objects.
    Scenario scenario_;           ///< What to serve, its timers refer to it.
    std::map<std::string, std::unique_ptr<test::NotifyingUbusObject>> objects_;  ///< On the bus.
    UloopTimerFactory factory_;                   ///< Makes the timers.
    std::vector<std::unique_ptr<Timer>> timers_;  ///< The pending registrations and notifications.
};

}  // namespace
}  // namespace marmot

int main(int argc, char** argv) {
    std::string socket;
    std::string scenario_path;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--ubus-socket" && i + 1 < argc) {
            socket = argv[++i];
        } else if (!arg.starts_with("--") && scenario_path.empty()) {
            scenario_path = arg;
        } else {
            std::fputs("Usage: marmot-mock-ubus [--ubus-socket PATH] SCENARIO.json\n", stderr);
            return 2;
        }
    }
    if (scenario_path.empty()) {
        std::fputs("Usage: marmot-mock-ubus [--ubus-socket PATH] SCENARIO.json\n", stderr);
        return 2;
    }
    auto scenario = marmot::readScenario(scenario_path);
    if (!scenario) {
        std::fprintf(stderr, "marmot-mock-ubus: %s\n", scenario.error().c_str());
        return 1;
    }
    auto loop = marmot::Uloop::create();
    if (!loop) {
        std::fprintf(stderr, "marmot-mock-ubus: %s\n", loop.error().c_str());
        return 1;
    }
    auto connection = marmot::UbusConnection::connect(socket);
    if (!connection) {
        std::fprintf(stderr, "marmot-mock-ubus: cannot connect to ubus: %s\n",
                     connection.error().c_str());
        return 1;
    }
    marmot::Mock mock(**connection, std::move(*scenario));
    // A signal ends the loop and is the normal end. Losing ubusd ends it without one.
    return marmot::Uloop::run() != 0 ? 0 : 1;
}
