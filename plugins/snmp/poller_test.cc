#include "snmp/poller.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/clock.h"
#include "openwrt/uloop.h"
#include "snmp/client.h"
#include "snmp/fake_switch.h"
#include "snmp/snapshot.h"
#include "snmp/targets.h"
#include "snmp/test_agent.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/run_loop.h"

namespace marmot::snmp {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

/// The requests of a poll that finds the Q-BRIDGE table: the scalars and each column but the
/// BRIDGE-MIB FDB.
constexpr size_t kRequestsWithQBridge = 1 + kColumnCount - 2;

MacAddr mac(uint8_t last) {
    MacAddr out;
    out.bytes = {0x02, 0, 0, 0, 0, last};
    return out;
}

/// A poller, the switch it polls and the clock that drives its timers.
struct Env {
    std::unique_ptr<Uloop> loop = Uloop::create().value();
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    std::unique_ptr<fake::TestAgent> agent;
    fake::FakeSwitch description = fake::makeSwitch(3);
    Target target;
    std::vector<PollOutcome> outcomes;
    std::unique_ptr<Poller> poller;

    /// Starts an agent that serves the switch, no poller yet.
    Env() {
        agent = fake::TestAgent::create(false);
        REQUIRE(agent != nullptr);
        description.fdb = {{mac(1), 1}, {mac(2), 2}};
        description.ports[1].neighbor = "ap-1";
        fake::serve(*agent, description);
        target = Target{.id = "sw1",
                        .address = agent->address,
                        .port = agent->port,
                        .community = "test",
                        .interval = seconds{60}};
    }

    /// Starts the poller, and fires its first timer.
    void start(const PollTimes& times = {}) {
        poller = Poller::create(
            timers, clock, target,
            [this](PollOutcome outcome) { outcomes.push_back(std::move(outcome)); }, times);
        timers.advance(milliseconds{1});
    }

    /// Runs the loop until @p count polls ended.
    bool waitFor(size_t count) const {
        return test::runUntil([&] { return outcomes.size() >= count; });
    }
};

TEST_CASE("a poll reads the switch and its ports", "[snmp_poller]") {
    Env env;
    env.start();
    REQUIRE(env.waitFor(1));
    const PollOutcome& outcome = env.outcomes[0];
    CHECK(outcome.kind == PollKind::kOk);
    CHECK(outcome.message.empty());
    CHECK(outcome.result.sys_name == "switch");
    CHECK(outcome.result.ports.size() == 3);
    CHECK(outcome.result.ports[1].neighbor == "ap-1");
    CHECK(outcome.result.fdb.size() == 2);
    CHECK(outcome.result.fdb_usable);
    CHECK(env.agent->requests.size() == kRequestsWithQBridge);
    CHECK(env.poller->counters().requests == kRequestsWithQBridge);
}

TEST_CASE("the BRIDGE-MIB FDB is read when the Q-BRIDGE one has no rows", "[snmp_poller]") {
    Env env;
    env.description.qbridge = false;
    fake::serve(*env.agent, env.description);
    env.start();
    REQUIRE(env.waitFor(1));
    CHECK(env.outcomes[0].kind == PollKind::kOk);
    CHECK(env.outcomes[0].result.fdb.size() == 2);
    CHECK(env.agent->requests.size() == kRequestsWithQBridge + 1);
}

TEST_CASE("a switch without the optional columns is polled all the same", "[snmp_poller]") {
    Env env;
    env.description.fdb.clear();
    env.description.lldp = false;
    fake::serve(*env.agent, env.description);
    env.start();
    REQUIRE(env.waitFor(1));
    CHECK(env.outcomes[0].kind == PollKind::kOk);
    CHECK(env.outcomes[0].result.ports.size() == 3);
    CHECK(env.outcomes[0].result.fdb.empty());
    CHECK(env.outcomes[0].result.warnings.empty());
}

TEST_CASE("a column that is missing gives a switch without ports", "[snmp_poller]") {
    Env env;
    std::erase_if(env.agent->mib, [](const auto& entry) {
        return entry.first.startsWith(columnOid(Column::kHcInOctets));
    });
    env.start();
    REQUIRE(env.waitFor(1));
    CHECK(env.outcomes[0].kind == PollKind::kOk);
    CHECK(env.outcomes[0].result.ports.empty());
    CHECK(env.outcomes[0].result.warnings.size() == 1);
}

TEST_CASE("the next poll starts one interval after the end of the previous one", "[snmp_poller]") {
    Env env;
    env.start();
    REQUIRE(env.waitFor(1));
    env.timers.advance(seconds{59});
    test::runFor(milliseconds{20});
    CHECK(env.outcomes.size() == 1);
    env.timers.advance(seconds{1});
    REQUIRE(env.waitFor(2));
    CHECK(env.outcomes[1].kind == PollKind::kOk);
}

TEST_CASE("a switch that never answers is unreachable after three tries", "[snmp_poller]") {
    Env env;
    env.agent->silent = true;
    env.start();
    REQUIRE(test::runUntil([&] { return env.agent->requests.size() == 1; }));
    env.timers.advance(kRequestTimeout);
    REQUIRE(test::runUntil([&] { return env.agent->requests.size() == 2; }));
    env.timers.advance(kRequestTimeout);
    REQUIRE(test::runUntil([&] { return env.agent->requests.size() == 3; }));
    CHECK(env.outcomes.empty());
    env.timers.advance(kRequestTimeout);
    REQUIRE(env.outcomes.size() == 1);
    CHECK(env.outcomes[0].kind == PollKind::kUnreachable);
    CHECK(env.poller->counters().timeouts == 1);
    // It tries again at the next interval, and finds the switch back.
    env.agent->silent = false;
    env.timers.advance(seconds{60});
    REQUIRE(env.waitFor(2));
    CHECK(env.outcomes[1].kind == PollKind::kOk);
}

TEST_CASE("a reply with an error status is a failed poll", "[snmp_poller]") {
    Env env;
    env.agent->script = [](const fake::Bytes& request, size_t) {
        return std::vector<fake::Bytes>{fake::encodeResponse(fake::requestIdOf(request), {}, 2)};
    };
    env.start();
    REQUIRE(env.waitFor(1));
    CHECK(env.outcomes[0].kind == PollKind::kFailed);
    CHECK_FALSE(env.outcomes[0].message.empty());
    CHECK(env.poller->counters().timeouts == 0);
}

TEST_CASE("a column that fails is a warning when it is optional and a failed poll otherwise",
          "[snmp_poller]") {
    for (const Column column : {Column::kLldpName, Column::kFdbQBridge, Column::kIfName}) {
        Env env;
        env.agent->failing = {columnOid(column)};
        env.start();
        REQUIRE(env.waitFor(1));
        if (column == Column::kIfName) {
            CHECK(env.outcomes[0].kind == PollKind::kFailed);
            continue;
        }
        CHECK(env.outcomes[0].kind == PollKind::kOk);
        CHECK(env.outcomes[0].result.warnings.size() == 1);
        CHECK(env.outcomes[0].result.ports.size() == 3);
        // A failed FDB cannot be trusted, a failed LLDP table only means no neighbors.
        CHECK(env.outcomes[0].result.fdb_usable == (column == Column::kLldpName));
    }
}

TEST_CASE("an FDB whose status cannot be read gives no attachments", "[snmp_poller]") {
    for (const bool qbridge : {true, false}) {
        Env env;
        env.description.qbridge = qbridge;
        fake::serve(*env.agent, env.description);
        env.agent->failing = {
            columnOid(qbridge ? Column::kFdbQBridgeStatus : Column::kFdbBridgeStatus)};
        env.start();
        REQUIRE(env.waitFor(1));
        CHECK(env.outcomes[0].kind == PollKind::kOk);
        CHECK_FALSE(env.outcomes[0].result.fdb_usable);
        CHECK(env.outcomes[0].result.fdb.empty());
        CHECK(env.outcomes[0].result.warnings.size() == 1);
        CHECK(env.outcomes[0].result.ports.size() == 3);
    }
}

TEST_CASE("a switch without the FDB status gives a note and no attachments", "[snmp_poller]") {
    Env env;
    env.description.fdb_status = false;
    fake::serve(*env.agent, env.description);
    env.start();
    REQUIRE(env.waitFor(1));
    CHECK(env.outcomes[0].kind == PollKind::kOk);
    CHECK(env.outcomes[0].result.fdb.empty());
    CHECK(env.outcomes[0].result.warnings.size() == 1);
}

TEST_CASE("a poll over its deadline is dropped and the next one starts over", "[snmp_poller]") {
    Env env;
    env.agent->silent = true;
    env.start(PollTimes{.request_timeout = seconds{2}, .deadline = seconds{1}});
    REQUIRE(test::runUntil([&] { return env.agent->requests.size() == 1; }));
    env.timers.advance(seconds{1});
    REQUIRE(env.outcomes.size() == 1);
    CHECK(env.outcomes[0].kind == PollKind::kDeadline);
    // The counts of the dropped client stay.
    CHECK(env.poller->counters().requests == 1);
    CHECK(env.poller->counters().timeouts == 0);
    env.agent->silent = false;
    env.timers.advance(seconds{60});
    REQUIRE(env.waitFor(2));
    CHECK(env.outcomes[1].kind == PollKind::kOk);
    CHECK(env.poller->counters().requests == 1 + kRequestsWithQBridge);
}

TEST_CASE("retargeting polls the new switch at once", "[snmp_poller]") {
    Env env;
    env.start();
    REQUIRE(env.waitFor(1));
    auto other = fake::TestAgent::create(false);
    REQUIRE(other != nullptr);
    fake::FakeSwitch description = fake::makeSwitch(1);
    description.sys_name = "other";
    fake::serve(*other, description);
    Target target = env.target;
    target.port = other->port;
    target.interval = seconds{30};
    env.poller->retarget(target);
    env.timers.advance(milliseconds{1});
    REQUIRE(env.waitFor(2));
    CHECK(env.outcomes[1].result.sys_name == "other");
    // The interval is the new one.
    env.timers.advance(seconds{30});
    REQUIRE(env.waitFor(3));
}

TEST_CASE("retargeting drops the poll in flight", "[snmp_poller]") {
    Env env;
    env.agent->silent = true;
    env.start();
    REQUIRE(test::runUntil([&] { return env.agent->requests.size() == 1; }));
    env.agent->silent = false;
    env.poller->retarget(env.target);
    env.timers.advance(milliseconds{1});
    REQUIRE(env.waitFor(1));
    CHECK(env.outcomes[0].kind == PollKind::kOk);
    CHECK(env.outcomes.size() == 1);
}

TEST_CASE("a socket that cannot be set up fails the poll, and the next one tries again",
          "[snmp_poller]") {
    Env env;
    const Target good = env.target;
    // A datagram socket cannot be connected to the broadcast address.
    env.target.address = IpAddr::parse("255.255.255.255").value_or(IpAddr{});
    env.start();
    REQUIRE(env.outcomes.size() == 1);
    CHECK(env.outcomes[0].kind == PollKind::kFailed);
    CHECK(env.outcomes[0].message.find("connect") != std::string::npos);
    // The configuration is fixed.
    env.poller->retarget(good);
    env.timers.advance(milliseconds{1});
    REQUIRE(env.waitFor(2));
    CHECK(env.outcomes[1].kind == PollKind::kOk);
}

TEST_CASE("the next poll tries to set the socket up again", "[snmp_poller]") {
    Env env;
    env.target.address = IpAddr::parse("255.255.255.255").value_or(IpAddr{});
    env.start();
    REQUIRE(env.outcomes.size() == 1);
    env.timers.advance(seconds{60});
    CHECK(env.outcomes.size() == 2);
    CHECK(env.outcomes[1].kind == PollKind::kFailed);
}

TEST_CASE("the texts of a switch are cut where they come in", "[snmp_poller]") {
    Env env;
    env.description.sys_name = std::string(100, 's');
    env.description.ports[0].name = std::string(100, 'n');
    env.description.ports[1].neighbor = std::string(100, 'a');
    fake::serve(*env.agent, env.description);
    env.start();
    REQUIRE(env.waitFor(1));
    const PollResult& result = env.outcomes[0].result;
    CHECK(result.sys_name == std::string(64, 's'));
    CHECK(result.ports[0].name == std::string(64, 'n'));
    CHECK(result.ports[1].neighbor == std::string(64, 'a'));
}

TEST_CASE("a failed Q-BRIDGE walk is not followed by the BRIDGE-MIB one", "[snmp_poller]") {
    Env env;
    env.agent->failing = {columnOid(Column::kFdbQBridge)};
    env.start();
    REQUIRE(env.waitFor(1));
    CHECK(env.outcomes[0].kind == PollKind::kOk);
    CHECK_FALSE(env.outcomes[0].result.fdb_usable);
    // The status of the FDB is not read either.
    CHECK(env.agent->requests.size() == kRequestsWithQBridge - 1);
}

TEST_CASE("a poller that is destroyed in the middle of a poll calls nothing", "[snmp_poller]") {
    Env env;
    env.start();
    REQUIRE(test::runUntil([&] { return env.agent->requests.size() >= 3; }));
    env.poller.reset();
    test::runFor(milliseconds{30});
    env.timers.advance(seconds{120});
    CHECK(env.outcomes.empty());
}

}  // namespace
}  // namespace marmot::snmp
