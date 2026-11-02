// Tests against a real SNMP agent: a private snmpd of net-snmp on the loopback address. They check
// that what net-snmp encodes is what the client and the module understand.

#include <fcntl.h>
#include <linux/prctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>  // NOLINT(modernize-deprecated-headers): kill is not in <csignal>.
#include <sys/poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/subject.h"
#include "openwrt/file.h"
#include "openwrt/uloop.h"
#include "snmp/client.h"
#include "snmp/message.h"
#include "snmp/oid.h"
#include "snmp/poller.h"
#include "snmp/snapshot.h"
#include "snmp/snmp_module.h"
#include "snmp/targets.h"
#include "tests/scenarios/scenario.h"
#include "tests/support/manual_clock.h"
#include "tests/support/run_loop.h"
#include "tests/support/temp_dir.h"

namespace marmot::snmp {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

/// The community of the private agent.
constexpr const char* kCommunity = "interop";

/// The MAC addresses that the agent's FDB has: a device that the Inventory knows, and another.
constexpr const char* kKnownMac = "0.17.34.51.68.7";    // 00:11:22:33:44:07
constexpr const char* kUnknownMac = "0.17.34.51.68.8";  // 00:11:22:33:44:08

/// Finds a free UDP port on the loopback address.
uint16_t freePort() {
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    REQUIRE(fd >= 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(address);
    const bool ok = ::bind(fd, reinterpret_cast<sockaddr*>(&address), length) == 0 &&
                    ::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0;
    ::close(fd);
    REQUIRE(ok);
    return ntohs(address.sin_port);
}

/// Returns whether the agent at @p port answers a Get of sysName within @p wait.
bool answers(uint16_t port, milliseconds wait) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bool replied = false;
    const std::vector<Oid> oids = {Oid::parse("1.3.6.1.2.1.1.5.0").value_or(Oid{})};
    const auto request = encodeGet(kCommunity, 1, oids);
    if (request && ::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0 &&
        ::send(fd, request->data(), request->size(), 0) > 0) {
        pollfd events{.fd = fd, .events = POLLIN, .revents = 0};
        // A refused connection makes the socket readable too, with an error and no reply.
        std::array<char, 1> reply{};
        replied = ::poll(&events, 1, static_cast<int>(wait.count())) > 0 &&
                  ::recv(fd, reply.data(), reply.size(), MSG_PEEK) > 0;
    }
    ::close(fd);
    return replied;
}

/// A private snmpd, started with the given configuration and killed with the object.
///
/// It reads no other configuration and keeps its state in a directory of its own.
class Snmpd {
  public:
    /// Starts the agent on a free port with @p lines added to its configuration, and waits until
    /// it answers. Returns null if it does not.
    static std::unique_ptr<Snmpd> start(const std::string& lines) {
        auto agent = std::unique_ptr<Snmpd>(new Snmpd());
        agent->port_ = freePort();
        agent->dir_.write("snmpd.conf",
                          "agentaddress udp:127.0.0.1:" + std::to_string(agent->port_) +
                              "\nrocommunity " + kCommunity + " 127.0.0.1\n" + lines);
        const std::string conf = agent->dir_.file("snmpd.conf");
        const std::string pid_file = agent->dir_.file("snmpd.pid");
        const std::string persistent = "SNMP_PERSISTENT_DIR=" + agent->dir_.path();
        const std::string log = agent->dir_.file("snmpd.log");
        std::vector<char*> arguments = {const_cast<char*>(MARMOT_SNMPD),
                                        const_cast<char*>("-C"),
                                        const_cast<char*>("-c"),
                                        const_cast<char*>(conf.c_str()),
                                        const_cast<char*>("-f"),
                                        const_cast<char*>("-Lo"),
                                        const_cast<char*>("-p"),
                                        const_cast<char*>(pid_file.c_str()),
                                        nullptr};
        std::vector<char*> environment;
        for (char** entry = environ; *entry != nullptr; ++entry) {
            environment.push_back(*entry);
        }
        environment.push_back(const_cast<char*>(persistent.c_str()));
        environment.push_back(nullptr);
        // The child asks to be killed when this process ends however it ends, which no destructor
        // does after a failed REQUIRE (there are no exceptions to unwind) or a SIGKILL.
        const pid_t parent = ::getpid();
        const pid_t child = ::fork();
        if (child < 0) {
            return nullptr;
        }
        if (child == 0) {
            ::prctl(PR_SET_PDEATHSIG, SIGKILL);
            // The parent may have gone before the request took effect.
            const int fd = ::open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (::getppid() != parent || fd < 0 || ::dup2(fd, STDOUT_FILENO) < 0 ||
                ::dup2(fd, STDERR_FILENO) < 0) {
                ::_exit(1);
            }
            ::execve(MARMOT_SNMPD, arguments.data(), environment.data());
            ::_exit(127);
        }
        agent->pid_ = child;
        // The agent needs a moment to load its MIBs. A request that nobody listens for is refused
        // at once, so each try waits for the end of its 100 ms.
        for (int attempt = 0; attempt < 150; ++attempt) {
            if (answers(agent->port_, milliseconds{100})) {
                return agent;
            }
            if (::waitpid(agent->pid_, nullptr, WNOHANG) == agent->pid_) {
                agent->pid_ = 0;
                break;
            }
            ::usleep(100000);
        }
        // Say why it did not start.
        const auto text = readFile(log, kMaxSmallFileBytes);
        UNSCOPED_INFO("snmpd.log: " << text.value_or("(no log)"));
        return nullptr;
    }

    Snmpd(const Snmpd&) = delete;
    Snmpd& operator=(const Snmpd&) = delete;

    /// Stops the agent.
    ~Snmpd() {
        if (pid_ <= 0) {
            return;
        }
        ::kill(pid_, SIGTERM);
        for (int attempt = 0; attempt < 100; ++attempt) {
            if (::waitpid(pid_, nullptr, WNOHANG) == pid_) {
                return;
            }
            ::usleep(20000);
        }
        ::kill(pid_, SIGKILL);
        ::waitpid(pid_, nullptr, 0);
    }

    /// Returns the UDP port.
    uint16_t port() const { return port_; }

  private:
    Snmpd() = default;

    test::TempDir dir_;  ///< The configuration, the state and the log.
    uint16_t port_ = 0;  ///< Where the agent listens.
    pid_t pid_ = 0;      ///< The process, 0 if none.
};

/// Returns the ifIndex of the loopback interface, which the host's agent has with the type 24.
uint32_t loopbackIndex() {
    const uint32_t index = if_nametoindex("lo");
    REQUIRE(index != 0);
    return index;
}

/// The agent of the tests, started once. The loopback interface is turned into an Ethernet one by
/// an override of its ifType, which gives a port with all the columns of the module. The rest is
/// what a switch has: a bridge address, a bridge port on that interface, two FDB entries and a
/// neighbor.
Snmpd& agent() {
    static std::unique_ptr<Snmpd> instance;
    if (!instance) {
        const std::string index = std::to_string(loopbackIndex());
        instance = Snmpd::start(
            "sysname interop\n"
            "override 1.3.6.1.2.1.2.2.1.3." +
            index +
            " integer 6\n"
            "override 1.3.6.1.2.1.17.1.1.0 octet_str \"abcdef\"\n"
            "override 1.3.6.1.2.1.17.1.4.1.2.5 integer " +
            index +
            "\n"
            "override 1.3.6.1.2.1.17.7.1.2.2.1.2.1." +
            kKnownMac +
            " integer 5\n"
            "override 1.3.6.1.2.1.17.7.1.2.2.1.2.1." +
            kUnknownMac +
            " integer 5\n"
            "override 1.3.6.1.2.1.17.7.1.2.2.1.3.1." +
            kKnownMac +
            " integer 3\n"
            "override 1.3.6.1.2.1.17.7.1.2.2.1.3.1." +
            kUnknownMac +
            " integer 3\n"
            "override 1.0.8802.1.1.2.1.4.1.1.9.0.5.1 octet_str \"ap-1\"\n");
    }
    REQUIRE(instance != nullptr);
    return *instance;
}

/// Everything a client test needs.
struct Env {
    std::unique_ptr<Uloop> loop = Uloop::create().value();
    UloopTimerFactory timers;
    std::unique_ptr<Client> client;

    /// Creates a client of the agent with @p community, which waits 150 ms for a reply.
    explicit Env(const std::string& community = kCommunity) {
        client = Client::create(timers, IpAddr::parse("127.0.0.1").value_or(IpAddr{}),
                                agent().port(), community, milliseconds{150})
                     .value();
    }
};

Oid oid(const std::string& dotted) { return Oid::parse(dotted).value_or(Oid{}); }

/// Gets @p oids and waits for the end.
std::expected<std::vector<VarBind>, Error> get(Env& env, std::vector<Oid> oids) {
    std::optional<std::expected<std::vector<VarBind>, Error>> result;
    const auto started =
        env.client->get(std::move(oids), [&result](auto reply) { result = std::move(reply); });
    REQUIRE(started.has_value());
    REQUIRE(test::runUntil([&] { return result.has_value(); }));
    return std::move(result).value_or(std::unexpected(Error{}));
}

/// Walks @p column and waits for the end.
std::expected<WalkResult, Error> walk(Env& env, const Oid& column) {
    std::optional<std::expected<WalkResult, Error>> result;
    const auto started =
        env.client->walk(column, kMaxRows, [&result](auto reply) { result = std::move(reply); });
    REQUIRE(started.has_value());
    REQUIRE(test::runUntil([&] { return result.has_value(); }));
    return std::move(result).value_or(std::unexpected(Error{}));
}

TEST_CASE("a Get of sysName and sysUpTime is answered", "[snmp_interop]") {
    Env env;
    const auto reply = get(env, {oid("1.3.6.1.2.1.1.5.0"), oid("1.3.6.1.2.1.1.3.0")});
    REQUIRE(reply.has_value());
    REQUIRE(reply->size() == 2);
    CHECK((*reply)[0].value.type == ValueType::kOctetString);
    CHECK((*reply)[0].value.bytes == "interop");
    CHECK((*reply)[1].value.type == ValueType::kTimeTicks);
    CHECK((*reply)[1].value.number > 0);
}

TEST_CASE("a walk of a Counter64 column ends at the end of the column", "[snmp_interop]") {
    Env env;
    const Oid column = oid("1.3.6.1.2.1.31.1.1.1.6");
    const auto rows = walk(env, column);
    REQUIRE(rows.has_value());
    CHECK_FALSE(rows->capped);
    REQUIRE_FALSE(rows->rows.empty());
    for (const VarBind& row : rows->rows) {
        CHECK(row.oid.startsWith(column));
        CHECK(row.value.type == ValueType::kCounter64);
    }
    // The loopback interface is in it.
    CHECK(std::ranges::any_of(
        rows->rows, [&](const VarBind& row) { return row.oid.ids.back() == loopbackIndex(); }));
}

TEST_CASE("what is missing is noSuchInstance or noSuchObject", "[snmp_interop]") {
    Env env;
    const auto reply = get(env, {oid("1.3.6.1.2.1.1.5.1"), oid("1.3.6.1.2.1.99.99.0")});
    REQUIRE(reply.has_value());
    REQUIRE(reply->size() == 2);
    CHECK((*reply)[0].value.type == ValueType::kNoSuchInstance);
    CHECK((*reply)[1].value.type == ValueType::kNoSuchObject);
}

TEST_CASE("a walk past the end of the MIB ends with an endOfMibView", "[snmp_interop]") {
    Env env;
    const auto rows = walk(env, oid("2.1"));
    REQUIRE(rows.has_value());
    CHECK(rows->rows.empty());
    CHECK_FALSE(rows->capped);
}

/// Sends one GetBulk for @p start to the agent over a socket of its own and returns the reply.
std::optional<Response> rawBulk(const Oid& start) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    REQUIRE(fd >= 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(agent().port());
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    std::optional<Response> response;
    const auto request = encodeGetBulk(kCommunity, 7, 0, 5, std::vector<Oid>{start});
    std::vector<uint8_t> buffer(kMaxMessageBytes);
    pollfd events{.fd = fd, .events = POLLIN, .revents = 0};
    if (request && ::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0 &&
        ::send(fd, request->data(), request->size(), 0) > 0 && ::poll(&events, 1, 2000) > 0) {
        const ssize_t size = ::recv(fd, buffer.data(), buffer.size(), 0);
        if (size > 0) {
            auto decoded =
                decodeResponse(std::span<const uint8_t>(buffer.data(), static_cast<size_t>(size)));
            if (decoded) {
                response = std::move(*decoded);
            }
        }
    }
    ::close(fd);
    return response;
}

TEST_CASE("the agent answers a GetBulk past the end with an endOfMibView", "[snmp_interop]") {
    const auto response = rawBulk(oid("2.1"));
    REQUIRE(response.has_value());
    const Response answer = response.value_or(Response{});
    CHECK(answer.request_id == 7);
    REQUIRE_FALSE(answer.varbinds.empty());
    CHECK(answer.varbinds[0].value.type == ValueType::kEndOfMibView);
}

TEST_CASE("a wrong community gets no answer", "[snmp_interop]") {
    Env env("wrong");
    const auto reply = get(env, {oid("1.3.6.1.2.1.1.5.0")});
    REQUIRE_FALSE(reply.has_value());
    CHECK(reply.error().kind == ErrorKind::kTimeout);
}

TEST_CASE("the Q-BRIDGE FDB, the bridge ports and LLDP of the agent are walked", "[snmp_interop]") {
    Env env;
    const auto fdb = walk(env, columnOid(Column::kFdbQBridge));
    REQUIRE(fdb.has_value());
    CHECK(fdb->rows.size() == 2);
    for (const VarBind& row : fdb->rows) {
        CHECK(row.value.type == ValueType::kInteger);
        CHECK(row.value.integer == 5);
        // The FDB id and the six bytes of the MAC.
        CHECK(row.oid.ids.size() == columnOid(Column::kFdbQBridge).ids.size() + 7);
    }
    const auto ports = walk(env, columnOid(Column::kBasePortIfIndex));
    REQUIRE(ports.has_value());
    CHECK(ports->rows.size() == 1);
    const auto lldp = walk(env, columnOid(Column::kLldpName));
    REQUIRE(lldp.has_value());
    REQUIRE(lldp->rows.size() == 1);
    CHECK(lldp->rows[0].value.bytes == "ap-1");
}

/// A target for the agent.
Target target() {
    return Target{.id = "sw1",
                  .address = IpAddr::parse("127.0.0.1").value_or(IpAddr{}),
                  .port = agent().port(),
                  .community = kCommunity,
                  .interval = seconds{60}};
}

TEST_CASE("a poll of the agent finds the port, its neighbor and the FDB", "[snmp_interop]") {
    const auto loop = Uloop::create().value();
    static_cast<void>(agent());
    std::optional<PollOutcome> outcome;
    UloopTimerFactory timers;
    test::ManualClock clock;
    const auto poller = Poller::create(timers, clock, target(),
                                       [&outcome](PollOutcome done) { outcome = std::move(done); });
    REQUIRE(test::runUntil([&] { return outcome.has_value(); }));
    const PollOutcome done = outcome.value_or(PollOutcome{});
    CHECK(done.kind == PollKind::kOk);
    const PollResult& result = done.result;
    CHECK(result.sys_name == "interop");
    CHECK(result.uptime_ticks.has_value());
    CHECK(result.bridge_mac.value_or(MacAddr{}).bytes ==
          MacAddr{.bytes = {'a', 'b', 'c', 'd', 'e', 'f'}}.bytes);
    const auto port = std::ranges::find(result.ports, loopbackIndex(), &PortData::if_index);
    REQUIRE(port != result.ports.end());
    CHECK(port->name == "lo");
    CHECK(port->neighbor == "ap-1");
    CHECK(result.fdb_usable);
    CHECK(result.fdb.size() == 2);
    CHECK(std::ranges::all_of(result.fdb,
                              [&](const FdbRow& row) { return row.if_index == loopbackIndex(); }));
}

TEST_CASE("the module reports the port and attaches the known device only", "[snmp_interop]") {
    const auto loop = Uloop::create().value();
    static_cast<void>(agent());
    test::Scenario scenario;
    test::TempDir conf;
    test::TempDir sys;
    conf.write("marmot", "config snmp_target 'sw1'\n\toption address '127.0.0.1'\n\toption port '" +
                             std::to_string(agent().port()) + "'\n\toption community '" +
                             kCommunity + "'\n");
    scenario.core->inventory.neighborSeen(test::mac(7), test::ip("192.168.1.50"), "br-lan");
    // The requests of the module may need a retry, so its timers and clock are real. The Core
    // keeps its own.
    UloopTimerFactory timers;
    const SystemClock clock;
    SnmpModule module(sys.path());
    Context context{.core = *scenario.core,
                    .timers = timers,
                    .clock = clock,
                    .config = ModuleConfig{.options = {}, .confdir = conf.path()}};
    REQUIRE(module.start(context).has_value());
    const auto polled = [&module] {
        const auto counters = module.status().counters;
        const auto found = counters.find("polls");
        return found != counters.end() && found->second >= 1;
    };
    REQUIRE(test::runUntil(polled));

    const Inventory& inventory = scenario.core->inventory;
    const Port* lo = inventory.ports().find(PortRef{.switch_id = "sw1", .name = "lo"});
    REQUIRE(lo != nullptr);
    CHECK(lo->neighbor == "ap-1");
    const auto sw = inventory.switches().find("sw1");
    REQUIRE(sw != inventory.switches().end());
    CHECK(sw->second.sys_name == "interop");
    const Device* known = inventory.device(test::mac(7));
    REQUIRE(known != nullptr);
    CHECK(known->attached.current().value_or(PortRef{}) ==
          PortRef{.switch_id = "sw1", .name = "lo"});
    CHECK(inventory.device(test::mac(8)) == nullptr);
    CHECK(module.status().message.empty());
    module.stop();
}

}  // namespace
}  // namespace marmot::snmp
