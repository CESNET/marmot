#include "flows/flows_module.h"

extern "C" {
#include <unirec/unirec.h>
}

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>  // NOLINT(build/c++17): makes the script executable.
#include <fstream>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/subject.h"
#include "flows/test_producer.h"
#include "openwrt/blob.h"
#include "openwrt/uloop.h"
#include "tests/scenarios/scenario.h"
#include "tests/support/blob_path.h"
#include "tests/support/run_loop.h"

namespace marmot::flows {
namespace {

using ::marmot::test::hasAt;
using ::marmot::test::ip;
using ::marmot::test::itemsAt;
using ::marmot::test::numberAt;
using ::marmot::test::runFor;
using ::marmot::test::runUntil;
using ::marmot::test::Scenario;
using ::marmot::test::stringAt;
using test::produce;
using test::Sample;
using test::ScopedDir;

using std::chrono::milliseconds;
using std::chrono::seconds;

/// The samples of a client 192.168.1.12 and a server .11 that answers on port 22.
std::vector<Sample> sshSamples(size_t count) {
    std::vector<Sample> samples(count);
    for (Sample& sample : samples) {
        sample.src = {192, 168, 1, 12};
        sample.dst = {192, 168, 1, 11};
        sample.src_port = 40000;
        sample.dst_port = 22;
        sample.syn_size = 60;
        sample.flags_rev = 0x12;
        sample.idp_rev = "SSH-2.0-test\r\n";
    }
    return samples;
}

/// Writes the script @p path that appends its arguments to @p log and then runs @p tail.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void writeScript(const std::string& path, const std::string& log, const std::string& tail) {
    std::ofstream file(path);
    file << "#!/bin/sh\necho \"$*\" >> " << log << "\n" << tail << "\n";
    file.close();
    std::filesystem::permissions(path, std::filesystem::perms::owner_all);
}

/// Returns the lines of @p path, none if it does not exist.
std::vector<std::string> linesOf(const std::string& path) {
    std::vector<std::string> lines;
    std::ifstream file(path);
    std::string line;
    while (std::getline(file, line)) {
        lines.push_back(line);
    }
    return lines;
}

/// The module on the Core of a scenario, with the real loop.
struct Env {
    /// Lets the Inventory know the server, the MAC is the one that the samples carry, and writes
    /// a script that logs its arguments and succeeds.
    Env() {
        writeScript(helper(), log(), "exit 0");
        scenario.core->inventory.neighborSeen(MacAddr{.bytes = {2, 0, 0, 0, 0, 11}},
                                              ip("192.168.1.11"), "br-lan");
    }

    /// Returns the script that stands for the helper of the profile.
    std::string helper() const { return tools.file("helper.sh"); }

    /// Returns the file that the script logs to.
    std::string log() const { return tools.file("helper.log"); }

    /// Returns the lines that the script logged.
    std::vector<std::string> runs() const { return linesOf(log()); }

    /// Runs the loop until the script logged @p count lines. The timers are run too, which is how
    /// the loop of the daemon continues after a run.
    bool waitForRuns(size_t count) {
        return runUntil([&] {
            scenario.timers.advance(milliseconds{0});
            return runs().size() >= count;
        });
    }

    /// Returns the context of the module, with the configuration directory of the test.
    Context context() {
        ModuleConfig config;
        config.confdir = conf.file("");
        return Context{.core = *scenario.core,
                       .timers = scenario.timers,
                       .clock = scenario.clock,
                       .config = std::move(config)};
    }

    /// Adds the interface of a network, which is monitored if @p monitored and up if @p up.
    void addInterface(const std::string& network, const std::string& device, bool monitored,
                      bool up = true) const {
        Inventory& inventory = scenario.core->inventory;
        std::vector<NetworkName> networks = inventory.monitoredNetworks();
        if (monitored) {
            networks.push_back(NetworkName{.name = network});
        }
        inventory.setMonitoredNetworks(networks);
        inventory.interfaceState(InterfaceState{
            .network = network, .device = device, .up = up, .prefixes = {}, .members = {}});
    }

    /// Writes the firewall configuration with the given lines in its `defaults` section.
    void writeFirewall(const std::string& options) const {
        std::ofstream file(conf.file("firewall"));
        file << "config defaults\n" << options;
    }

    /// Returns the SSH server of the samples, or nullptr.
    const ServiceInfo* service() const {
        const Device* device =
            scenario.core->inventory.device(MacAddr{.bytes = {2, 0, 0, 0, 0, 11}});
        return device != nullptr ? device->services.find(22) : nullptr;
    }

    std::unique_ptr<Uloop> loop = Uloop::create().value();  ///< The loop, which comes first.
    Scenario scenario;                                      ///< The Core and its timers.
    ScopedDir conf;                                         ///< The UCI directory.
    ScopedDir tools;                                        ///< The script and what it writes.
};

TEST_CASE("the module reads flows and tells the Inventory", "[module]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", sshSamples(3)));
    FlowsModule module("f:" + dir.file("flows.trap"), env.helper());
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

TEST_CASE("the module adds the flow statistics of a device to the reply", "[module]") {
    Env env;
    const ScopedDir dir;
    std::vector<Sample> samples = sshSamples(3);
    for (Sample& sample : samples) {
        sample.bytes = 100;
        sample.bytes_rev = 300;
        sample.tls_sni = "example.org";
    }
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", samples));
    FlowsModule module("f:" + dir.file("flows.trap"), env.helper());
    Context context = env.context();
    const MacAddr server{.bytes = {2, 0, 0, 0, 0, 11}};
    const MacAddr client{.bytes = {2, 0, 0, 0, 0, 12}};
    env.scenario.core->inventory.neighborSeen(client, ip("192.168.1.12"), "br-lan");

    // Nothing is kept before a record came, and nothing is added for another device.
    BlobBuilder none;
    module.deviceDetail(server, none);
    CHECK_FALSE(none.view().find("stats").has_value());

    REQUIRE(module.start(context).has_value());
    // The flows reach the statistics from the loop, after the reader counted them.
    REQUIRE(runUntil([&] {
        BlobBuilder probe;
        module.deviceDetail(server, probe);
        return numberAt(probe.view(), {"stats", "inside", "records"}) == 3;
    }));
    BlobBuilder reply;
    module.deviceDetail(server, reply);
    const BlobView view = reply.view();
    CHECK(hasAt(view, {"stats", "since"}));
    CHECK(numberAt(view, {"stats", "inside", "records"}) == 3);
    // The server sent what the flow counts in the other direction.
    CHECK(numberAt(view, {"stats", "inside", "sent"}) == 900);
    CHECK(numberAt(view, {"stats", "inside", "received"}) == 300);
    CHECK(numberAt(view, {"stats", "outside", "records"}) == 0);
    const auto peers = itemsAt(view, {"stats", "peers"});
    REQUIRE(peers.size() == 1);
    CHECK(stringAt(peers[0], {"ip"}) == "192.168.1.12");
    CHECK(itemsAt(peers[0], {"names"}).empty());
    CHECK(numberAt(peers[0], {"estimate"}) == 1200);
    CHECK(itemsAt(view, {"stats", "services"}).empty());

    // The client started the flows, so it has the name and the service of the server.
    BlobBuilder from_client;
    module.deviceDetail(client, from_client);
    const auto client_peers = itemsAt(from_client.view(), {"stats", "peers"});
    REQUIRE(client_peers.size() == 1);
    CHECK(stringAt(client_peers[0], {"ip"}) == "192.168.1.11");
    CHECK(itemsAt(client_peers[0], {"names"}).size() == 1);
    const auto services = itemsAt(from_client.view(), {"stats", "services"});
    REQUIRE(services.size() == 1);
    CHECK(stringAt(services[0], {"protocol"}) == "tcp");
    CHECK(numberAt(services[0], {"port"}) == 22);

    BlobBuilder other;
    module.deviceDetail(MacAddr{.bytes = {2, 0, 0, 0, 0, 99}}, other);
    CHECK_FALSE(other.view().find("stats").has_value());
    module.stop();
}

TEST_CASE("the module answers the hourly flow statistics of a device", "[module]") {
    Env env;
    const ScopedDir dir;
    std::vector<Sample> samples = sshSamples(3);
    for (Sample& sample : samples) {
        sample.bytes = 100;
        sample.bytes_rev = 300;
    }
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", samples));
    FlowsModule module("f:" + dir.file("flows.trap"), env.helper());
    Context context = env.context();
    const MacAddr server{.bytes = {2, 0, 0, 0, 0, 11}};
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] {
        BlobBuilder probe;
        module.deviceDetail(server, probe);
        return numberAt(probe.view(), {"stats", "inside", "records"}) == 3;
    }));

    BlobBuilder reply;
    module.deviceQuery(server, reply);
    const auto hours = itemsAt(reply.view(), {"hours"});
    REQUIRE(hours.size() == 1);
    CHECK(hasAt(hours[0], {"start"}));
    // The records came in this hour, so it is the current one.
    CHECK(numberAt(reply.view(), {"current"}) == numberAt(hours[0], {"start"}));
    CHECK(numberAt(hours[0], {"inside", "records"}) == 3);
    CHECK(numberAt(hours[0], {"inside", "sent"}) == 900);
    const auto open_ports = itemsAt(hours[0], {"open_ports"});
    REQUIRE(open_ports.size() == 1);
    CHECK(numberAt(open_ports[0], {}) == 22);
    const auto peers = itemsAt(hours[0], {"peers"});
    REQUIRE(peers.size() == 1);
    CHECK(stringAt(peers[0], {"ip"}) == "192.168.1.12");
    CHECK(stringAt(peers[0], {"location"}) == "inside");
    CHECK(numberAt(peers[0], {"records"}) == 3);
    CHECK_FALSE(hasAt(peers[0], {"names"}));
    CHECK_FALSE(hasAt(hours[0], {"peers_min_estimate"}));

    // A device without statistics has an empty list.
    BlobBuilder other;
    module.deviceQuery(MacAddr{.bytes = {2, 0, 0, 0, 0, 99}}, other);
    CHECK(hasAt(other.view(), {"current"}));
    CHECK(hasAt(other.view(), {"hours"}));
    CHECK(itemsAt(other.view(), {"hours"}).empty());
    module.stop();
}

TEST_CASE("a device that leaves the Inventory loses its flow statistics", "[module]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", sshSamples(3)));
    FlowsModule module("f:" + dir.file("flows.trap"), env.helper());
    Context context = env.context();
    const MacAddr server{.bytes = {2, 0, 0, 0, 0, 11}};
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] {
        BlobBuilder probe;
        module.deviceDetail(server, probe);
        return numberAt(probe.view(), {"stats", "inside", "records"}) == 3;
    }));

    // Forgetting the device and seeing it again must not bring the old statistics back.
    REQUIRE(env.scenario.core->inventory.forgetDevice(server));
    env.scenario.core->inventory.neighborSeen(server, ip("192.168.1.11"), "br-lan");
    BlobBuilder reply;
    module.deviceDetail(server, reply);
    CHECK_FALSE(reply.view().find("stats").has_value());
    module.stop();
}

TEST_CASE("a stopped module keeps no statistics, a device that left meanwhile starts empty",
          "[module]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", sshSamples(3)));
    FlowsModule module("f:" + dir.file("flows.trap"), env.helper());
    Context context = env.context();
    const MacAddr server{.bytes = {2, 0, 0, 0, 0, 11}};
    const auto records = [&] {
        BlobBuilder probe;
        module.deviceDetail(server, probe);
        return numberAt(probe.view(), {"stats", "inside", "records"});
    };
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] { return records() == 3; }));
    module.stop();

    // The file is read again at each start, so the old figures would add up to 6 if they were
    // kept over the stop.
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] { return module.status().counters["records"] == 3; }));
    runFor(milliseconds{200});
    CHECK(records() == 3);
    module.stop();

    // Nobody listens for the removal while the module is stopped.
    REQUIRE(env.scenario.core->inventory.forgetDevice(server));
    env.scenario.core->inventory.neighborSeen(server, ip("192.168.1.11"), "br-lan");
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] { return module.status().counters["records"] == 3; }));
    runFor(milliseconds{200});
    CHECK(records() == 3);
    module.stop();
}

TEST_CASE("the module can be stopped and started again", "[module]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", sshSamples(1)));
    FlowsModule module("f:" + dir.file("flows.trap"), env.helper());
    Context context = env.context();
    for (int round = 0; round < 2; ++round) {
        REQUIRE(module.start(context).has_value());
        REQUIRE(runUntil([&] { return module.status().counters["records"] == 1; }));
        module.stop();
        // The second run reads the file again.
        CHECK(module.status().counters.empty());
    }
}

/// Tells whether libunirec is back to its static field table.
bool tableIsStatic() {
    return ur_field_specs.ur_last_id == ur_field_specs.ur_last_statically_defined_id;
}

TEST_CASE("the field table of libunirec is released when the module stops or fails to start",
          "[module]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", sshSamples(1)));
    FlowsModule module("f:" + dir.file("flows.trap"), env.helper());
    Context context = env.context();
    // The producer left its fields in the table, and the module defines more.
    for (int round = 0; round < 2; ++round) {
        REQUIRE(module.start(context).has_value());
        REQUIRE(runUntil([&] { return module.status().counters["records"] == 1; }));
        CHECK_FALSE(tableIsStatic());
        module.stop();
        CHECK(tableIsStatic());
    }

    // A start that fails after the check of the table releases it too.
    FlowsModule missing("f:" + dir.file("missing.trap"), env.helper());
    REQUIRE_FALSE(missing.start(context).has_value());
    CHECK(tableIsStatic());
}

TEST_CASE("an input that cannot be opened is an error state", "[module]") {
    Env env;
    const ScopedDir dir;
    FlowsModule module("f:" + dir.file("missing.trap"), env.helper());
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
    FlowsModule module("f:" + dir.file("bad.trap"), env.helper());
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
    FlowsModule module("f:" + dir.file("plain.trap"), env.helper());
    Context context = env.context();
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] { return module.status().counters["records"] == 2; }));
    const ModuleStatus status = module.status();
    CHECK(status.state == ModuleState::kRunning);
    CHECK(status.message.find("TCP_SYN_SIZE") != std::string::npos);
    CHECK(status.message.find("DNSSD_RESPONSES") != std::string::npos);
    module.stop();
}

/// The probes of the client 192.168.1.12, which the Inventory knows, to @p count ports of the
/// server .11, which nobody answers.
std::vector<Sample> probeSamples(size_t count) {
    std::vector<Sample> samples(count);
    for (size_t i = 0; i < count; ++i) {
        samples[i].src = {192, 168, 1, 12};
        samples[i].dst = {192, 168, 1, 11};
        samples[i].src_port = 40000;
        samples[i].dst_port = static_cast<uint16_t>(1000 + i);
        samples[i].syn_size = 60;
    }
    return samples;
}

/// Returns the alerts of the type scan.
std::vector<Alert> scanAlerts(const Env& env) {
    std::vector<Alert> found;
    env.scenario.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if (alert.type == AlertType::kScan) {
            found.push_back(alert);
        }
    });
    return found;
}

TEST_CASE("the module raises the alert of a scan with its key and summary", "[module][scan]") {
    Env env;
    env.scenario.core->inventory.neighborSeen(MacAddr{.bytes = {2, 0, 0, 0, 0, 12}},
                                              ip("192.168.1.12"), "br-lan");
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", probeSamples(3)));
    FlowsModule module("f:" + dir.file("flows.trap"), env.helper());
    Context context = env.context();
    context.config.options["scan_ports"] = {"3"};
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] { return !scanAlerts(env).empty(); }));

    const std::vector<Alert> alerts = scanAlerts(env);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject(MacAddr{.bytes = {2, 0, 0, 0, 0, 12}}));
    CHECK(alerts[0].key == "ports");
    CHECK(alerts[0].summary.ends_with("probed 3 TCP ports of 192.168.1.11 within 5 minutes"));
    CHECK(module.status().counters["scan_findings"] == 1);
    CHECK(module.status().counters["scan_untracked"] == 0);
    CHECK(module.status().counters["stats_untracked"] == 0);
    CHECK(module.alertTypes() == std::vector<AlertType>{AlertType::kScan});
    module.stop();
}

TEST_CASE("a second scan of another target folds into the alert of the first", "[module][scan]") {
    Env env;
    env.scenario.core->inventory.neighborSeen(MacAddr{.bytes = {2, 0, 0, 0, 0, 12}},
                                              ip("192.168.1.12"), "br-lan");
    std::vector<Sample> samples = probeSamples(3);
    std::vector<Sample> other = samples;
    for (Sample& sample : other) {
        sample.dst = {192, 168, 1, 13};
    }
    samples.insert(samples.end(), other.begin(), other.end());
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", samples));
    FlowsModule module("f:" + dir.file("flows.trap"), env.helper());
    Context context = env.context();
    context.config.options["scan_ports"] = {"3"};
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] { return module.status().counters["scan_findings"] == 2; }));

    // One alert, which counts both findings and keeps the target of the first.
    const std::vector<Alert> alerts = scanAlerts(env);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].key == "ports");
    CHECK(alerts[0].count == 2);
    CHECK(alerts[0].summary.find("192.168.1.11") != std::string::npos);
    module.stop();
}

TEST_CASE("the module raises the alert of a scan of many hosts outside", "[module][scan]") {
    Env env;
    env.scenario.core->inventory.neighborSeen(MacAddr{.bytes = {2, 0, 0, 0, 0, 12}},
                                              ip("192.168.1.12"), "br-lan");
    std::vector<Sample> samples = probeSamples(2);
    for (size_t i = 0; i < samples.size(); ++i) {
        samples[i].dst = {198, 51, 100, static_cast<uint8_t>(1 + i)};
        samples[i].dst_port = 23;
    }
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", samples));
    FlowsModule module("f:" + dir.file("flows.trap"), env.helper());
    Context context = env.context();
    context.config.options["scan_hosts_outside"] = {"2"};
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] { return !scanAlerts(env).empty(); }));

    const std::vector<Alert> alerts = scanAlerts(env);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].key == "hosts:outside");
    CHECK(alerts[0].summary.ends_with(
        "probed TCP port 23 on 2 hosts outside the monitored networks within 5 minutes"));
    module.stop();
}

TEST_CASE("the scan options are read at start and at reload, a bad one is reported",
          "[module][scan]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", probeSamples(1)));
    FlowsModule module("f:" + dir.file("flows.trap"), env.helper());
    Context context = env.context();
    context.config.options["scan_ports"] = {"1"};
    context.config.options["scan_hosts_outside"] = {"many"};
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] { return module.status().counters["records"] == 1; }));
    const std::string message = module.status().message;
    CHECK(message.find("scan_ports") != std::string::npos);
    CHECK(message.find("scan_hosts_outside") != std::string::npos);

    // The reload brings valid ones and the message goes away.
    ModuleConfig config = context.config;
    config.options = {{"scan_ports", {"20"}}, {"scan_hosts_inside", {"5"}}};
    module.reload(config);
    CHECK(module.status().message.find("scan_") == std::string::npos);
    module.stop();
}

/// A module that reads a file of one record, with the helper of the profile.
struct ProfileEnv : Env {
    /// Creates the module with a script that logs its arguments and then runs @p tail.
    explicit ProfileEnv(const std::string& tail) : module("f:" + dir.file("none.trap"), helper()) {
        writeScript(helper(), log(), tail);
        REQUIRE(produce("f:" + dir.file("none.trap") + ":w", sshSamples(1)));
    }

    ScopedDir dir;       ///< The empty input.
    FlowsModule module;  ///< The module under test.
};

TEST_CASE("the module sets up the profile for the netdevs of the monitored networks", "[profile]") {
    ProfileEnv env("exit 0");
    env.addInterface("guest", "br-guest", false);
    Context context = env.context();
    REQUIRE(env.module.start(context).has_value());
    REQUIRE(env.waitForRuns(1));
    CHECK(env.runs()[0] == "-c " + context.config.confdir + " -f -- br-lan");

    // A new monitored network, listed in sorted order after the next tick.
    runFor(milliseconds{100});
    env.addInterface("iot", "br-iot", true);
    env.scenario.timers.advance(seconds{60});
    REQUIRE(env.waitForRuns(2));
    CHECK(env.runs()[1] == "-c " + context.config.confdir + " -- br-iot br-lan");
    CHECK(env.module.status().message.empty());
    env.module.stop();
}

TEST_CASE("a network that is down is not given to the script", "[profile]") {
    ProfileEnv env("exit 0");
    env.addInterface("iot", "br-iot", true, false);
    Context context = env.context();
    REQUIRE(env.module.start(context).has_value());
    REQUIRE(env.waitForRuns(1));
    CHECK(env.runs()[0] == "-c " + context.config.confdir + " -f -- br-lan");

    // It is used as soon as it is up.
    env.addInterface("iot", "br-iot", true);
    env.scenario.timers.advance(seconds{60});
    REQUIRE(env.waitForRuns(2));
    CHECK(env.runs()[1] == "-c " + context.config.confdir + " -- br-iot br-lan");
    env.module.stop();
}

TEST_CASE("an interface that goes up is applied without waiting for the timer", "[profile]") {
    ProfileEnv env("exit 0");
    // Nothing is known about the interfaces yet, as when the daemon has just started.
    env.scenario.restart(false);
    Context context = env.context();
    env.scenario.core->inventory.setMonitoredNetworks({NetworkName{.name = "iot"}});
    REQUIRE(env.module.start(context).has_value());
    runFor(milliseconds{100});
    CHECK(env.runs().empty());

    env.scenario.core->inventory.interfaceState(InterfaceState{
        .network = "iot", .device = "br-iot", .up = true, .prefixes = {}, .members = {}});
    REQUIRE(env.waitForRuns(1));
    CHECK(env.runs()[0] == "-c " + context.config.confdir + " -f -- br-iot");
    env.module.stop();
}

TEST_CASE("the profile is not touched while netifd has not reported", "[profile]") {
    ProfileEnv env("exit 0");
    // The interface comes back from the saved state, with an unknown state and no netdev.
    env.scenario.restart(false);
    REQUIRE(env.scenario.core->inventory.interfaces().find("lan") != nullptr);
    Context context = env.context();
    env.scenario.core->inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    REQUIRE(env.module.start(context).has_value());
    env.module.reload(context.config);
    env.scenario.timers.advance(seconds{60});
    runFor(milliseconds{100});
    CHECK(env.runs().empty());

    // The first report says that it is down, so the profile is disabled.
    env.scenario.core->inventory.interfaceState(InterfaceState{
        .network = "lan", .device = "br-lan", .up = false, .prefixes = {}, .members = {}});
    REQUIRE(env.waitForRuns(1));
    CHECK(env.runs()[0] == "-c " + context.config.confdir + " -f --");
    env.module.stop();
}

TEST_CASE("the interfaces of one netifd dump give one run, not one for each", "[profile]") {
    ProfileEnv env("exit 0");
    env.scenario.restart(false);
    Context context = env.context();
    env.scenario.core->inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    REQUIRE(env.module.start(context).has_value());

    // The dump reports a network that is not monitored first, then the monitored one.
    Inventory& inventory = env.scenario.core->inventory;
    inventory.interfaceState(InterfaceState{
        .network = "guest", .device = "br-guest", .up = true, .prefixes = {}, .members = {}});
    inventory.interfaceState(InterfaceState{
        .network = "lan", .device = "br-lan", .up = true, .prefixes = {}, .members = {}});
    REQUIRE(env.waitForRuns(1));
    runFor(milliseconds{200});
    CHECK(env.runs() == std::vector<std::string>{"-c " + context.config.confdir + " -f -- br-lan"});
    env.module.stop();
}

TEST_CASE("the script runs without netdevs when the last network goes down", "[profile]") {
    ProfileEnv env("exit 0");
    Context context = env.context();
    REQUIRE(env.module.start(context).has_value());
    REQUIRE(env.waitForRuns(1));
    CHECK(env.runs()[0] == "-c " + context.config.confdir + " -f -- br-lan");
    runFor(milliseconds{100});

    env.scenario.core->inventory.interfaceState(InterfaceState{
        .network = "lan", .device = "br-lan", .up = false, .prefixes = {}, .members = {}});
    REQUIRE(env.waitForRuns(2));
    CHECK(env.runs()[1] == "-c " + context.config.confdir + " --");
    env.module.stop();
}

TEST_CASE("the script runs on reload, with no netdevs if nothing is monitored", "[profile]") {
    ProfileEnv env("exit 0");
    Context context = env.context();
    // Nothing is monitored yet, but netifd reported, so the profile is disabled.
    env.scenario.core->inventory.setMonitoredNetworks({});
    REQUIRE(env.module.start(context).has_value());
    REQUIRE(env.waitForRuns(1));
    CHECK(env.runs()[0] == "-c " + context.config.confdir + " -f --");
    runFor(milliseconds{100});

    env.addInterface("lan", "br-lan", true);
    env.module.reload(context.config);
    REQUIRE(env.waitForRuns(2));
    CHECK(env.runs()[1] == "-c " + context.config.confdir + " -- br-lan");
    env.module.stop();
}

TEST_CASE("a change during a run is applied when the run ends", "[profile]") {
    ProfileEnv env("sleep 0.3");
    Context context = env.context();
    REQUIRE(env.module.start(context).has_value());
    REQUIRE(env.waitForRuns(1));
    // The script is still running.
    env.addInterface("iot", "br-iot", true);
    env.module.reload(context.config);
    runFor(milliseconds{50});
    CHECK(env.runs().size() == 1);
    REQUIRE(env.waitForRuns(2));
    CHECK(env.runs()[1] == "-c " + context.config.confdir + " -- br-iot br-lan");
    runFor(milliseconds{100});
    CHECK(env.runs().size() == 2);
    env.module.stop();
}

TEST_CASE("the profile is checked at every tick, and not again right after a success",
          "[profile]") {
    ProfileEnv env("exit 0");
    Context context = env.context();
    REQUIRE(env.module.start(context).has_value());
    REQUIRE(env.waitForRuns(1));
    runFor(milliseconds{100});

    // Nothing changed, so a success does not make the timer fire at once.
    env.scenario.timers.advance(milliseconds{0});
    runFor(milliseconds{100});
    CHECK(env.runs().size() == 1);

    // The helper is idempotent, so the module runs it at each tick and repairs a profile that
    // was deleted or changed meanwhile.
    for (size_t round = 2; round <= 3; ++round) {
        env.scenario.timers.advance(seconds{60});
        REQUIRE(env.waitForRuns(round));
        runFor(milliseconds{100});
        CHECK(env.runs().size() == round);
        CHECK(env.runs()[round - 1] == env.runs()[1]);
    }
    env.module.stop();
}

TEST_CASE("a failed run is a message and is tried again at the next tick", "[profile]") {
    ProfileEnv env("exit 1");
    Context context = env.context();
    REQUIRE(env.module.start(context).has_value());
    REQUIRE(env.waitForRuns(1));
    REQUIRE(runUntil([&] { return !env.module.status().message.empty(); }));
    CHECK(env.module.status().message.find("ipfixprobe profile") != std::string::npos);
    CHECK(env.module.status().state == ModuleState::kRunning);
    runFor(milliseconds{100});
    CHECK(env.runs().size() == 1);

    env.scenario.timers.advance(seconds{60});
    REQUIRE(env.waitForRuns(2));
    // Let the second run end, a tick during a run waits for the next one.
    runFor(milliseconds{200});
    // The script works now.
    writeScript(env.helper(), env.log(), "exit 0");
    env.scenario.timers.advance(seconds{60});
    REQUIRE(env.waitForRuns(3));
    REQUIRE(runUntil([&] { return env.module.status().message.empty(); }));
    runFor(milliseconds{100});
    CHECK(env.runs().size() == 3);
    env.module.stop();
}

TEST_CASE("the first run and the one after a failure make the script reload", "[profile]") {
    ProfileEnv env("exit 0");
    Context context = env.context();
    const std::string plain = "-c " + context.config.confdir + " -- br-lan";
    const std::string forced = "-c " + context.config.confdir + " -f -- br-lan";
    // Runs the next tick and waits until the script has ended.
    const auto tick = [&env](size_t runs) {
        env.scenario.timers.advance(seconds{60});
        REQUIRE(env.waitForRuns(runs));
        runFor(milliseconds{200});
    };
    REQUIRE(env.module.start(context).has_value());
    REQUIRE(env.waitForRuns(1));
    runFor(milliseconds{200});
    tick(2);
    // The script fails once and works again.
    writeScript(env.helper(), env.log(), "exit 1");
    tick(3);
    writeScript(env.helper(), env.log(), "exit 0");
    tick(4);
    tick(5);
    const std::vector<std::string> expected{forced, plain, plain, forced, plain};
    CHECK(env.runs() == expected);
    env.module.stop();
}

TEST_CASE("a script that cannot be started is a message", "[profile]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("none.trap") + ":w", sshSamples(1)));
    FlowsModule module("f:" + dir.file("none.trap"), env.tools.file("missing.sh"));
    Context context = env.context();
    REQUIRE(module.start(context).has_value());
    CHECK(module.status().message.find("cannot start") != std::string::npos);
    module.stop();
}

TEST_CASE("stopping the module lets the script finish and reports nothing", "[profile]") {
    ProfileEnv env("sleep 0.2");
    Context context = env.context();
    REQUIRE(env.module.start(context).has_value());
    REQUIRE(env.waitForRuns(1));
    env.module.stop();
    // The loop reaps the child without a callback, and the timer is gone.
    env.scenario.timers.advance(seconds{60});
    runFor(milliseconds{400});
    CHECK(env.runs().size() == 1);
}

TEST_CASE("flow offloading in the firewall is a warning, checked at the ticks", "[firewall]") {
    ProfileEnv env("exit 0");
    Context context = env.context();
    env.writeFirewall("\toption flow_offloading '1'\n");
    REQUIRE(env.module.start(context).has_value());
    CHECK(env.module.status().message.find("Flow offloading is on") != std::string::npos);
    CHECK(env.module.status().state == ModuleState::kRunning);

    env.writeFirewall("\toption flow_offloading '0'\n\toption flow_offloading_hw '1'\n");
    env.scenario.timers.advance(seconds{60});
    CHECK(env.module.status().message.find("Flow offloading is on") != std::string::npos);

    env.writeFirewall("\toption synflood_protect '1'\n");
    env.scenario.timers.advance(seconds{60});
    CHECK(env.module.status().message.empty());
    env.module.stop();
}

TEST_CASE("a missing firewall file is no warning", "[firewall]") {
    ProfileEnv env("exit 0");
    Context context = env.context();
    REQUIRE(env.module.start(context).has_value());
    CHECK(env.module.status().message.empty());
    env.module.stop();
}

TEST_CASE("the messages are shown together, the most important first", "[firewall]") {
    Env env;
    const ScopedDir dir;
    REQUIRE(test::produceRaw("f:" + dir.file("plain.trap") + ":w", test::kPlainFormat, 2,
                             test::kPlainBytes, false));
    FlowsModule module("f:" + dir.file("plain.trap"), env.tools.file("missing.sh"));
    Context context = env.context();
    env.writeFirewall("\toption flow_offloading '1'\n");
    REQUIRE(module.start(context).has_value());
    REQUIRE(runUntil([&] { return module.status().counters["records"] == 2; }));
    const std::string message = module.status().message;
    const auto cannot = message.find("cannot set up");
    const auto offloading = message.find("Flow offloading");
    const auto format = message.find("format lacks");
    REQUIRE(cannot != std::string::npos);
    REQUIRE(offloading != std::string::npos);
    REQUIRE(format != std::string::npos);
    CHECK(cannot < offloading);
    CHECK(offloading < format);
    module.stop();
}

}  // namespace
}  // namespace marmot::flows
