#include "flows/flows_module.h"

#include <cstddef>
#include <memory>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "flows/test_producer.h"
#include "openwrt/uloop.h"
#include "tests/scenarios/scenario.h"
#include "tests/support/run_loop.h"

namespace marmot::flows {
namespace {

using ::marmot::test::ip;
using ::marmot::test::runUntil;
using ::marmot::test::Scenario;
using test::produce;
using test::Sample;
using test::ScopedDir;

/// The samples of a client 192.168.1.12 and a server .11 that answers on port 22.
std::vector<Sample> sshSamples(size_t count) {
    std::vector<Sample> samples(count);
    for (Sample& sample : samples) {
        sample.src = {192, 168, 1, 12};
        sample.dst = {192, 168, 1, 11};
        sample.src_port = 40000;
        sample.dst_port = 22;
        sample.flags = 0x02;
        sample.flags_rev = 0x12;
        sample.idp_rev = "SSH-2.0-test\r\n";
    }
    return samples;
}

/// The module on the Core of a scenario, with the real loop.
struct Env {
    /// Lets the Inventory know the server, the MAC is the one that the samples carry.
    Env() {
        scenario.core->inventory.neighborSeen(MacAddr{.bytes = {2, 0, 0, 0, 0, 11}},
                                              ip("192.168.1.11"), "br-lan");
    }

    /// Returns the context of the module.
    Context context() {
        return Context{.core = *scenario.core,
                       .timers = timers,
                       .clock = scenario.clock,
                       .config = ModuleConfig{}};
    }

    /// Returns the SSH server of the samples, or nullptr.
    const ServiceInfo* service() const {
        const Device* device =
            scenario.core->inventory.device(MacAddr{.bytes = {2, 0, 0, 0, 0, 11}});
        return device != nullptr ? device->services.find(22) : nullptr;
    }

    std::unique_ptr<Uloop> loop = Uloop::create().value();  ///< The loop, which comes first.
    Scenario scenario;                                      ///< The Core.
    UloopTimerFactory timers;                               ///< The timers of the module.
};

TEST_CASE("the module reads flows and tells the Inventory", "[module]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", sshSamples(3)));
    FlowsModule module("f:" + dir.file("flows.trap"));
    Context context = env.context();
    REQUIRE(module.start(context).has_value());
    CHECK(module.status().state == ModuleState::kRunning);
    CHECK_FALSE(module.status().last_data.has_value());

    REQUIRE(runUntil([&] { return env.service() != nullptr; }));
    REQUIRE(runUntil([&] { return module.status().counters["records"] == 3; }));
    ModuleStatus status = module.status();
    CHECK(status.state == ModuleState::kRunning);
    CHECK(status.message.empty());
    CHECK(status.counters["dropped"] == 0);
    CHECK(status.counters["malformed"] == 0);
    CHECK(status.last_data.has_value());
    CHECK(env.service()->banner == "SSH-2.0-test");
    module.stop();
    CHECK(module.status().state == ModuleState::kStopped);
}

TEST_CASE("the module can be stopped and started again", "[module]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", sshSamples(1)));
    FlowsModule module("f:" + dir.file("flows.trap"));
    Context context = env.context();
    for (int round = 0; round < 2; ++round) {
        REQUIRE(module.start(context).has_value());
        REQUIRE(runUntil([&] { return module.status().counters["records"] == 1; }));
        module.stop();
        // The second run reads the file again.
        CHECK(module.status().counters.empty());
    }
}

TEST_CASE("an input that cannot be opened is an error state", "[module]") {
    Env env;
    const ScopedDir dir;
    FlowsModule module("f:" + dir.file("missing.trap"));
    Context context = env.context();
    const auto started = module.start(context);
    REQUIRE_FALSE(started.has_value());
    const ModuleStatus status = module.status();
    CHECK(status.state == ModuleState::kError);
    CHECK(status.message == started.error());
    CHECK_FALSE(status.message.empty());
}

TEST_CASE("a format without a required field is an error state with the reason", "[module]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(test::produceRaw("f:" + dir.file("bad.trap") + ":w", "uint16 SRC_PORT", 2, 2, false));
    FlowsModule module("f:" + dir.file("bad.trap"));
    Context context = env.context();
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] { return module.status().state == ModuleState::kError; }));
    CHECK(module.status().message.find("missing") != std::string::npos);
    module.stop();
}

TEST_CASE("missing optional fields are a message and the module runs", "[module]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(test::produceRaw("f:" + dir.file("plain.trap") + ":w", test::kPlainFormat, 2,
                             test::kPlainBytes, false));
    FlowsModule module("f:" + dir.file("plain.trap"));
    Context context = env.context();
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] { return module.status().counters["records"] == 2; }));
    const ModuleStatus status = module.status();
    CHECK(status.state == ModuleState::kRunning);
    CHECK(status.message.find("DNSSD_RESPONSES") != std::string::npos);
    module.stop();
}

}  // namespace
}  // namespace marmot::flows
