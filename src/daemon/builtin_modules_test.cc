#include "daemon/builtin_modules.h"

#include <chrono>
#include <memory>
#include <string>
#include <utility>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/subject.h"
#include "daemon/module_manager.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"
#include "tests/support/counting_ids.h"
#include "tests/support/deferred_ubus_object.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/private_ubusd.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;

/// Returns the status of the module @p module in @p manager, empty if there is none.
ModuleStatus statusOf(const ModuleManager& manager, const std::string& module) {
    for (const ModuleReport& report : manager.status().modules) {
        if (report.name == module) {
            return report.status;
        }
    }
    return ModuleStatus{};
}

/// Runs the loop until @p done is true or five seconds passed.
template <typename Done>
void runUntil(Done done) {
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (!done() && std::chrono::steady_clock::now() < end) {
        Uloop::runOnce(milliseconds{5});
    }
}

/// Runs the loop for @p duration.
void runFor(milliseconds duration) {
    const auto end = std::chrono::steady_clock::now() + duration;
    while (std::chrono::steady_clock::now() < end) {
        Uloop::runOnce(milliseconds{5});
    }
}

TEST_CASE("the neighbours are dumped again when the delayed dump of netifd brings an interface up",
          "[builtin]") {
    const auto loop = Uloop::create().value();
    const auto ubusd = test::PrivateUbusd::start().value();
    const auto server = UbusConnection::connect(ubusd->socketPath()).value();
    const auto client = UbusConnection::connect(ubusd->socketPath()).value();
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core(clock, timers, Limits{.max_devices = 10}, [](const Alert&) {}, test::countingIds());
    core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    const auto netifd =
        test::DeferredUbusObject::add(*server, "network.interface", "dump").value_or(nullptr);
    REQUIRE(netifd != nullptr);

    ModuleManager manager(core, timers, clock);
    for (std::unique_ptr<Module>& module : builtInModules(*client)) {
        manager.add(std::move(module));
    }
    manager.apply({});

    // The first dump of the neighbours comes before netifd answered, and nothing follows.
    runUntil([&] {
        return netifd->pending() == 1 && statusOf(manager, "neighbors").counters["dumps_done"] == 1;
    });
    runFor(milliseconds{200});
    REQUIRE(netifd->pending() == 1);
    CHECK(statusOf(manager, "neighbors").counters["dumps"] == 1);

    const auto reply =
        BlobBuilder::fromJson(R"({"interface":[{"interface":"lan","up":true,"l3_device":"lo"}]})");
    REQUIRE(reply.has_value());
    netifd->complete(*reply);
    runUntil([&] { return statusOf(manager, "neighbors").counters["dumps_done"] == 2; });
    CHECK(statusOf(manager, "links").counters["interfaces"] == 1);
    CHECK(statusOf(manager, "neighbors").counters["dumps"] == 2);
    CHECK(statusOf(manager, "neighbors").counters["dumps_done"] == 2);
}

}  // namespace
}  // namespace marmot
