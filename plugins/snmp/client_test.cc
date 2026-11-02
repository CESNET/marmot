#include "snmp/client.h"

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "openwrt/uloop.h"
#include "snmp/message.h"
#include "snmp/oid.h"
#include "tests/support/run_loop.h"

namespace marmot::snmp {
namespace {

using Bytes = std::vector<uint8_t>;
using std::chrono::milliseconds;

/// The wait for a reply in the tests, instead of 2 seconds.
constexpr milliseconds kTestTimeout{40};

/// The community of the requests.
constexpr const char* kCommunity = "test";

Oid oid(std::string_view dotted) {
    const auto parsed = Oid::parse(dotted);
    REQUIRE(parsed.has_value());
    return parsed.value_or(Oid{});
}

/// Returns the column used by the walks.
Oid column() { return oid("1.3.6.1.2.1.2.2.1.2"); }

/// Returns the row @p index of the column used by the walks.
Oid row(uint32_t index) {
    Oid out = column();
    out.ids.push_back(index);
    return out;
}

/// Returns a TLV, the length is below 128 or 256 in these tests.
Bytes tlv(uint8_t tag, const Bytes& content) {
    Bytes out{tag};
    if (content.size() < 0x80) {
        out.push_back(static_cast<uint8_t>(content.size()));
    } else {
        out.insert(out.end(), {0x81, static_cast<uint8_t>(content.size())});
    }
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

void append(Bytes& out, const Bytes& more) { out.insert(out.end(), more.begin(), more.end()); }

/// Returns the OBJECT IDENTIFIER of @p value, whose sub-identifiers are below 128.
Bytes oidTlv(const Oid& value) {
    Bytes content{static_cast<uint8_t>((value.ids[0] * 40) + value.ids[1])};
    for (size_t i = 2; i < value.ids.size(); ++i) {
        content.push_back(static_cast<uint8_t>(value.ids[i]));
    }
    return tlv(0x06, content);
}

/// Returns the varbind of an OCTET STRING.
VarBind text(const Oid& name, std::string_view value) {
    VarBind out;
    out.oid = name;
    out.value.type = ValueType::kOctetString;
    out.value.bytes = value;
    return out;
}

/// Returns the varbind of an exception.
VarBind exception(const Oid& name, ValueType type) {
    VarBind out;
    out.oid = name;
    out.value.type = type;
    return out;
}

/// Returns the varbind of a small INTEGER.
VarBind integer(const Oid& name, int32_t value) {
    VarBind out;
    out.oid = name;
    out.value.type = ValueType::kInteger;
    out.value.integer = value;
    return out;
}

/// Returns the TLV of the value of @p varbind, of the types that these tests use.
Bytes valueTlv(const Value& value) {
    switch (value.type) {
        case ValueType::kInteger:
            return tlv(0x02, {static_cast<uint8_t>(value.integer)});
        case ValueType::kOctetString:
            return tlv(0x04, Bytes(value.bytes.begin(), value.bytes.end()));
        case ValueType::kNoSuchObject:
            return tlv(0x80, {});
        case ValueType::kEndOfMibView:
            return tlv(0x82, {});
        default:
            return tlv(0x05, {});
    }
}

/// Returns a Response to the request with @p id.
Bytes response(int32_t id, const std::vector<VarBind>& varbinds, uint8_t error_status = 0) {
    Bytes list;
    for (const VarBind& varbind : varbinds) {
        Bytes content = oidTlv(varbind.oid);
        append(content, valueTlv(varbind.value));
        append(list, tlv(0x30, content));
    }
    Bytes pdu = tlv(0x02, {static_cast<uint8_t>(id >> 24), static_cast<uint8_t>(id >> 16),
                           static_cast<uint8_t>(id >> 8), static_cast<uint8_t>(id)});
    append(pdu, tlv(0x02, {error_status}));
    append(pdu, tlv(0x02, {error_status == 0 ? uint8_t{0} : uint8_t{1}}));
    append(pdu, tlv(0x30, list));
    Bytes message = tlv(0x02, {1});
    append(message, tlv(0x04, Bytes{'t', 'e', 's', 't'}));
    append(message, tlv(0xA2, pdu));
    return tlv(0x30, message);
}

/// Returns the size of the header of the TLV at @p data.
size_t headerSize(const uint8_t* data) { return data[1] < 0x80 ? 2 : 2 + (data[1] & 0x7fU); }

/// Returns the request id of a request that the client built, with a short community.
int32_t requestIdOf(const Bytes& request) {
    size_t pos = headerSize(request.data());
    pos += 3;                             // The version.
    pos += size_t{2} + request[pos + 1];  // The community.
    pos += headerSize(&request[pos]);
    int32_t id = 0;
    for (size_t i = 0; i < request[pos + 1]; ++i) {
        id = (id << 8) | request[pos + 2 + i];
    }
    return id;
}

/// A switch on the loopback address that answers as a script says.
class Agent {
  public:
    /// What the agent sends for a request: the datagrams, in order.
    using Script = std::function<std::vector<Bytes>(const Bytes& request, size_t index)>;

    /// Binds a socket to the loopback address, or returns null if the host has no such address.
    static std::unique_ptr<Agent> create(bool v6) {
        const int fd = ::socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return nullptr;
        }
        auto agent = std::unique_ptr<Agent>(new Agent(fd, v6));
        sockaddr_storage storage{};
        socklen_t length = 0;
        if (v6) {
            auto* sa = reinterpret_cast<sockaddr_in6*>(&storage);
            sa->sin6_family = AF_INET6;
            sa->sin6_addr = in6addr_loopback;
            length = sizeof(*sa);
        } else {
            auto* sa = reinterpret_cast<sockaddr_in*>(&storage);
            sa->sin_family = AF_INET;
            sa->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            length = sizeof(*sa);
        }
        if (::bind(fd, reinterpret_cast<sockaddr*>(&storage), length) != 0 ||
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&storage), &length) != 0) {
            return nullptr;
        }
        agent->port = ntohs(v6 ? reinterpret_cast<sockaddr_in6*>(&storage)->sin6_port
                               : reinterpret_cast<sockaddr_in*>(&storage)->sin_port);
        agent->address = IpAddr::parse(v6 ? "::1" : "127.0.0.1").value_or(IpAddr{});
        auto* raw = agent.get();
        agent->watch_ = UloopFd::add(fd, [raw] { raw->onReadable(); }).value();
        return agent;
    }

    Agent(const Agent&) = delete;
    Agent& operator=(const Agent&) = delete;

    ~Agent() {
        watch_.reset();
        ::close(fd_);
    }

    /// Closes the socket, so that a client that sends to the port is refused.
    void closeSocket() {
        watch_.reset();
        ::close(fd_);
        fd_ = ::socket(v6_ ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    }

    IpAddr address;               ///< The loopback address.
    uint16_t port = 0;            ///< The port that the agent listens on.
    std::vector<Bytes> requests;  ///< Every datagram received.
    Script script;                ///< Answers a request.

  private:
    Agent(int fd, bool v6) : fd_(fd), v6_(v6) {}

    /// Answers one datagram.
    void onReadable() {
        Bytes buffer(2000);
        sockaddr_storage from{};
        socklen_t length = sizeof(from);
        const ssize_t size = ::recvfrom(fd_, buffer.data(), buffer.size(), MSG_DONTWAIT,
                                        reinterpret_cast<sockaddr*>(&from), &length);
        if (size <= 0) {
            return;
        }
        buffer.resize(static_cast<size_t>(size));
        requests.push_back(buffer);
        if (!script) {
            return;
        }
        for (const Bytes& reply : script(buffer, requests.size() - 1)) {
            ::sendto(fd_, reply.data(), reply.size(), 0, reinterpret_cast<sockaddr*>(&from),
                     length);
        }
    }

    int fd_;                          ///< The socket.
    bool v6_;                         ///< Whether it is an IPv6 socket.
    std::unique_ptr<UloopFd> watch_;  ///< Calls onReadable().
};

/// Everything a test needs: the loop, the agent and a client for it.
struct Env {
    std::unique_ptr<Uloop> loop = Uloop::create().value();
    UloopTimerFactory timers;
    std::unique_ptr<Agent> agent;
    std::unique_ptr<Client> client;

    /// Starts the agent and the client on the IPv4 loopback address.
    Env() {
        agent = Agent::create(false);
        REQUIRE(agent != nullptr);
        client =
            Client::create(timers, agent->address, agent->port, kCommunity, kTestTimeout).value();
    }
};

/// The outcome of a request, once the callback ran.
template <typename T>
struct Slot {
    bool done = false;                                           ///< Whether the callback ran.
    std::expected<T, Error> outcome = std::unexpected(Error{});  ///< What it got.

    /// Stores what the callback got.
    void set(std::expected<T, Error> value) {
        done = true;
        outcome = std::move(value);
    }
};

/// The outcome of a get.
using GetResult = Slot<std::vector<VarBind>>;

/// The outcome of a walk.
using WalkOutcome = Slot<WalkResult>;

/// Starts a get of @p oids that stores its outcome in @p result.
void startGet(Client& client, std::vector<Oid> oids, GetResult& result) {
    const auto started =
        client.get(std::move(oids), [&result](auto outcome) { result.set(std::move(outcome)); });
    REQUIRE(started.has_value());
}

/// Starts a walk that stores its outcome in @p result.
void startWalk(Client& client, size_t max_rows, WalkOutcome& result) {
    REQUIRE(
        client.walk(column(), max_rows, [&result](auto outcome) { result.set(std::move(outcome)); })
            .has_value());
}

/// Returns a script that answers each request with the next of @p replies, a request after the
/// last one gets no answer. An empty entry is no answer either.
Agent::Script scripted(std::vector<std::function<std::vector<Bytes>(int32_t)>> replies) {
    return [replies = std::move(replies)](const Bytes& request, size_t index) {
        if (index >= replies.size() || !replies[index]) {
            return std::vector<Bytes>{};
        }
        return replies[index](requestIdOf(request));
    };
}

/// Returns a reply function with one Response of @p varbinds.
std::function<std::vector<Bytes>(int32_t)> reply(std::vector<VarBind> varbinds) {
    return [varbinds = std::move(varbinds)](int32_t id) {
        return std::vector<Bytes>{response(id, varbinds)};
    };
}

/// Returns the GetRequest that the client must have sent for @p oids.
Bytes expectedGet(const Bytes& request, const std::vector<Oid>& oids) {
    return encodeGet(kCommunity, requestIdOf(request), oids).value();
}

/// Returns the GetBulkRequest that the client must have sent from @p start.
Bytes expectedBulk(const Bytes& request, int32_t repetitions, const Oid& start) {
    return encodeGetBulk(kCommunity, requestIdOf(request), 0, repetitions, std::vector<Oid>{start})
        .value();
}

const Oid kSysName = Oid::parse("1.3.6.1.2.1.1.5.0").value_or(Oid{});
const Oid kSysDescr = Oid::parse("1.3.6.1.2.1.1.1.0").value_or(Oid{});

TEST_CASE("a get returns the varbinds in the order of the request", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({reply({text(kSysName, "sw-1"), integer(kSysDescr, 7)})});
    GetResult result;
    startGet(*env.client, {kSysName, kSysDescr}, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    REQUIRE(result.outcome->size() == 2);
    CHECK((*result.outcome)[0] == text(kSysName, "sw-1"));
    CHECK((*result.outcome)[1] == integer(kSysDescr, 7));
    CHECK(env.client->counters().requests == 1);
    CHECK(env.client->counters().timeouts == 0);
    CHECK(env.client->counters().dropped_replies == 0);
    // The request has the community and the OIDs.
    CHECK(env.agent->requests[0] == expectedGet(env.agent->requests[0], {kSysName, kSysDescr}));
}

TEST_CASE("a get works over IPv6", "[snmp_client]") {
    auto loop = Uloop::create().value();
    UloopTimerFactory timers;
    auto agent = Agent::create(true);
    if (agent == nullptr) {
        SKIP("no IPv6 loopback");
    }
    agent->script = scripted({reply({text(kSysName, "sw-6")})});
    auto client =
        Client::create(timers, agent->address, agent->port, kCommunity, kTestTimeout).value();
    GetResult result;
    startGet(*client, {kSysName}, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK((*result.outcome)[0] == text(kSysName, "sw-6"));
}

TEST_CASE("exception values are returned as they are", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({reply({exception(kSysName, ValueType::kNoSuchObject)})});
    GetResult result;
    startGet(*env.client, {kSysName}, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK((*result.outcome)[0].value.type == ValueType::kNoSuchObject);
}

TEST_CASE("a request starts from the callback of the one before", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({reply({text(kSysName, "a")}), reply({text(kSysName, "b")})});
    GetResult second;
    GetResult first;
    REQUIRE(env.client
                ->get({kSysName},
                      [&](auto reply_one) {
                          first.set(std::move(reply_one));
                          startGet(*env.client, {kSysName}, second);
                      })
                .has_value());
    REQUIRE(test::runUntil([&] { return second.done; }));
    CHECK(first.outcome.has_value());
    CHECK((*second.outcome)[0] == text(kSysName, "b"));
    // The ids are in sequence.
    CHECK(requestIdOf(env.agent->requests[1]) == requestIdOf(env.agent->requests[0]) + 1);
}

TEST_CASE("a reply with another request id is dropped and the wait goes on", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({[](int32_t id) {
        return std::vector<Bytes>{response(id + 1, {text(kSysName, "wrong")}),
                                  response(id, {text(kSysName, "right")})};
    }});
    GetResult result;
    startGet(*env.client, {kSysName}, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK((*result.outcome)[0] == text(kSysName, "right"));
    CHECK(env.client->counters().dropped_replies == 1);
}

TEST_CASE("a reply that does not decode is dropped", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({[](int32_t id) {
        return std::vector<Bytes>{Bytes{0x30, 0x03, 0x02}, response(id, {text(kSysName, "ok")})};
    }});
    GetResult result;
    startGet(*env.client, {kSysName}, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK(env.client->counters().dropped_replies == 1);
}

TEST_CASE("a request that gets no answer is sent again with the same id", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({nullptr, nullptr, reply({text(kSysName, "late")})});
    GetResult result;
    startGet(*env.client, {kSysName}, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK((*result.outcome)[0] == text(kSysName, "late"));
    REQUIRE(env.agent->requests.size() == 3);
    CHECK(env.agent->requests[1] == env.agent->requests[0]);
    CHECK(env.agent->requests[2] == env.agent->requests[0]);
    CHECK(env.client->counters().requests == 3);
    CHECK(env.client->counters().timeouts == 0);
}

TEST_CASE("three tries without a reply are a timeout", "[snmp_client]") {
    Env env;
    GetResult result;
    startGet(*env.client, {kSysName}, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE_FALSE(result.outcome.has_value());
    CHECK(result.outcome.error().kind == ErrorKind::kTimeout);
    CHECK(env.agent->requests.size() == 3);
    CHECK(env.client->counters().requests == 3);
    CHECK(env.client->counters().timeouts == 1);
    // The client is free for the next request.
    env.agent->script = scripted({reply({text(kSysName, "back")})});
    env.agent->requests.clear();
    GetResult again;
    startGet(*env.client, {kSysName}, again);
    REQUIRE(test::runUntil([&] { return again.done; }));
    CHECK(again.outcome.has_value());
}

TEST_CASE("a refused connection is counted and ends as a timeout", "[snmp_client]") {
    Env env;
    env.agent->closeSocket();
    GetResult result;
    startGet(*env.client, {kSysName}, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE_FALSE(result.outcome.has_value());
    CHECK(result.outcome.error().kind == ErrorKind::kTimeout);
    CHECK(env.client->counters().socket_errors > 0);
}

TEST_CASE("an error status is a failure", "[snmp_client]") {
    Env env;
    env.agent->script =
        scripted({[](int32_t id) { return std::vector<Bytes>{response(id, {}, 1)}; }});
    GetResult result;
    startGet(*env.client, {kSysName}, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE_FALSE(result.outcome.has_value());
    CHECK(result.outcome.error().kind == ErrorKind::kFailure);
    CHECK(env.client->counters().timeouts == 0);
    CHECK(env.agent->requests.size() == 1);
}

TEST_CASE("a get with fewer varbinds than OIDs is a failure", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({reply({text(kSysName, "only one")})});
    GetResult result;
    startGet(*env.client, {kSysName, kSysDescr}, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE_FALSE(result.outcome.has_value());
    CHECK(result.outcome.error().kind == ErrorKind::kFailure);
}

TEST_CASE("a get with a varbind for another OID is a failure", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({reply({text(kSysName, "a"), text(kSysName, "b")})});
    GetResult result;
    startGet(*env.client, {kSysName, kSysDescr}, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE_FALSE(result.outcome.has_value());
    CHECK(result.outcome.error().kind == ErrorKind::kFailure);
}

TEST_CASE("a request that cannot be encoded is refused without sending", "[snmp_client]") {
    Env env;
    bool called = false;
    const auto started = env.client->get({oid("1")}, [&](auto) { called = true; });
    CHECK_FALSE(started.has_value());
    test::runFor(milliseconds{20});
    CHECK_FALSE(called);
    CHECK(env.agent->requests.empty());
}

TEST_CASE("a walk of a column that cannot be encoded is refused", "[snmp_client]") {
    Env env;
    const auto started = env.client->walk(oid("1"), 10, [](auto) {});
    CHECK_FALSE(started.has_value());
    CHECK(env.agent->requests.empty());
}

TEST_CASE("a walk continues after a short reply from its last OID", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({
        reply({text(row(1), "a"), text(row(2), "b")}),
        reply({text(row(3), "c"), text(oid("1.3.6.1.2.1.2.2.1.3.1"), "next column")}),
    });
    WalkOutcome result;
    startWalk(*env.client, 100, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK(result.outcome->rows.size() == 3);
    CHECK(result.outcome->rows[2] == text(row(3), "c"));
    CHECK_FALSE(result.outcome->capped);
    REQUIRE(env.agent->requests.size() == 2);
    CHECK(env.agent->requests[0] == expectedBulk(env.agent->requests[0], 20, column()));
    CHECK(env.agent->requests[1] == expectedBulk(env.agent->requests[1], 20, row(2)));
    CHECK(requestIdOf(env.agent->requests[1]) == requestIdOf(env.agent->requests[0]) + 1);
}

TEST_CASE("a walk ends normally at an endOfMibView", "[snmp_client]") {
    Env env;
    env.agent->script =
        scripted({reply({text(row(1), "a"), exception(row(1), ValueType::kEndOfMibView)})});
    WalkOutcome result;
    startWalk(*env.client, 100, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK(result.outcome->rows.size() == 1);
    CHECK_FALSE(result.outcome->capped);
}

TEST_CASE("an endOfMibView is checked before the order of the OIDs", "[snmp_client]") {
    Env env;
    env.agent->script =
        scripted({reply({text(row(5), "a"), exception(row(1), ValueType::kEndOfMibView)})});
    WalkOutcome result;
    startWalk(*env.client, 100, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK(result.outcome->rows.size() == 1);
}

TEST_CASE("a walk of an empty column ends at once", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({reply({text(oid("1.3.6.1.2.1.2.2.1.3.1"), "other")})});
    WalkOutcome result;
    startWalk(*env.client, 100, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK(result.outcome->rows.empty());
}

TEST_CASE("a walk stops at the row cap when the column has more rows", "[snmp_client]") {
    Env env;
    env.agent->script = scripted(
        {reply({text(row(1), "a"), text(row(2), "b"), text(row(3), "c"), text(row(4), "d")})});
    WalkOutcome result;
    startWalk(*env.client, 3, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK(result.outcome->rows.size() == 3);
    CHECK(result.outcome->capped);
    CHECK(env.agent->requests[0] == expectedBulk(env.agent->requests[0], 20, column()));
    CHECK(env.agent->requests.size() == 1);
}

TEST_CASE("a column with exactly as many rows as the cap is not capped", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({
        reply({text(row(1), "a"), text(row(2), "b"), text(row(3), "c")}),
        reply({text(oid("1.3.6.1.2.1.2.2.1.3.1"), "other")}),
    });
    WalkOutcome result;
    startWalk(*env.client, 3, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK(result.outcome->rows.size() == 3);
    CHECK_FALSE(result.outcome->capped);
}

TEST_CASE("the cap counts the rows of all replies", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({
        reply({text(row(1), "a"), text(row(2), "b")}),
        reply({text(row(3), "c"), text(row(4), "d"), text(row(5), "e")}),
        reply({text(row(6), "f")}),
    });
    WalkOutcome result;
    startWalk(*env.client, 5, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE(result.outcome.has_value());
    CHECK(result.outcome->rows.size() == 5);
    CHECK(result.outcome->capped);
    CHECK(env.agent->requests.size() == 3);
}

TEST_CASE("a row that does not increase is a failure", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({reply({text(row(2), "a"), text(row(2), "again")})});
    WalkOutcome result;
    startWalk(*env.client, 100, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE_FALSE(result.outcome.has_value());
    CHECK(result.outcome.error().kind == ErrorKind::kFailure);
}

TEST_CASE("a row before the last one of the previous reply is a failure", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({reply({text(row(4), "a")}), reply({text(row(3), "back")})});
    WalkOutcome result;
    startWalk(*env.client, 100, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE_FALSE(result.outcome.has_value());
    CHECK(result.outcome.error().kind == ErrorKind::kFailure);
}

TEST_CASE("a reply without varbinds ends a walk as a failure", "[snmp_client]") {
    Env env;
    env.agent->script = scripted({reply({})});
    WalkOutcome result;
    startWalk(*env.client, 100, result);
    REQUIRE(test::runUntil([&] { return result.done; }));
    REQUIRE_FALSE(result.outcome.has_value());
    CHECK(result.outcome.error().kind == ErrorKind::kFailure);
}

TEST_CASE("an error status ends a walk as a failure and a silence as a timeout", "[snmp_client]") {
    Env env;
    env.agent->script =
        scripted({[](int32_t id) { return std::vector<Bytes>{response(id, {}, 1)}; }});
    WalkOutcome failed;
    startWalk(*env.client, 100, failed);
    REQUIRE(test::runUntil([&] { return failed.done; }));
    REQUIRE_FALSE(failed.outcome.has_value());
    CHECK(failed.outcome.error().kind == ErrorKind::kFailure);

    env.agent->script = scripted({reply({text(row(1), "a")})});
    env.agent->requests.clear();
    WalkOutcome timed_out;
    startWalk(*env.client, 100, timed_out);
    REQUIRE(test::runUntil([&] { return timed_out.done; }));
    REQUIRE_FALSE(timed_out.outcome.has_value());
    CHECK(timed_out.outcome.error().kind == ErrorKind::kTimeout);
}

TEST_CASE("a client that is destroyed with a request in flight calls nothing", "[snmp_client]") {
    Env env;
    // The agent answers late, after the client is gone, and the timer would fire too.
    env.agent->script = scripted({reply({text(kSysName, "late")})});
    bool called = false;
    REQUIRE(env.client->get({kSysName}, [&](auto) { called = true; }).has_value());
    env.client.reset();
    test::runFor(kTestTimeout * 5);
    CHECK_FALSE(called);

    // The same for a walk.
    env.client =
        Client::create(env.timers, env.agent->address, env.agent->port, kCommunity, kTestTimeout)
            .value();
    env.agent->script = nullptr;
    REQUIRE(env.client->walk(column(), 10, [&](auto) { called = true; }).has_value());
    env.client.reset();
    test::runFor(kTestTimeout * 5);
    CHECK_FALSE(called);
}

}  // namespace
}  // namespace marmot::snmp
