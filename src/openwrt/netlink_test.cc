#include "openwrt/netlink.h"

#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <memory>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "openwrt/uloop.h"
#include "tests/support/netlink_socket_test.h"
#include "tests/support/run_loop.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

/// The type of RTM_GETNEIGH and RTM_NEWNEIGH, as the kernel numbers them.
constexpr uint16_t kGetNeigh = 30;
constexpr uint16_t kNewNeigh = 28;
/// The number of the neighbour multicast group.
constexpr unsigned kGroupNeigh = 3;

/// Appends the bytes of @p value, in native order.
template <typename T>
void put(std::vector<std::byte>& out, T value) {
    std::array<std::byte, sizeof(T)> bytes{};
    std::memcpy(bytes.data(), &value, sizeof(T));
    out.insert(out.end(), bytes.begin(), bytes.end());
}

/// Appends a message of type @p type with @p payload bytes, padded, with the length @p length
/// in the header (the real one if zero), the flags @p flags and the sequence number @p seq.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void message(std::vector<std::byte>& out, uint16_t type, size_t payload, uint32_t length = 0,
             uint16_t flags = 0, uint32_t seq = 0) {
    put<uint32_t>(out, length != 0 ? length : static_cast<uint32_t>(16 + payload));
    put<uint16_t>(out, type);
    put<uint16_t>(out, flags);
    put<uint32_t>(out, seq);
    put<uint32_t>(out, 0);
    out.insert(out.end(), payload, std::byte{7});
    while (out.size() % 4 != 0) {
        out.push_back(std::byte{0});
    }
}

/// Appends an attribute of type @p type with @p size value bytes, padded, with the length
/// @p length in the header (the real one if zero).
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void attr(std::vector<std::byte>& out, uint16_t type, size_t size, uint16_t length = 0) {
    put<uint16_t>(out, length != 0 ? length : static_cast<uint16_t>(4 + size));
    put<uint16_t>(out, type);
    out.insert(out.end(), size, std::byte{9});
    while (out.size() % 4 != 0) {
        out.push_back(std::byte{0});
    }
}

TEST_CASE("a datagram is split into its messages", "[netlink]") {
    std::vector<std::byte> bytes;
    message(bytes, kNewNeigh, 5);
    message(bytes, NLMSG_DONE, 0);
    const NetlinkDatagram datagram = parseNetlinkDatagram(bytes);
    REQUIRE(datagram.messages.size() == 2);
    CHECK_FALSE(datagram.malformed);
    CHECK(datagram.messages[0].type == kNewNeigh);
    CHECK(datagram.messages[0].payload.size() == 5);
    CHECK(datagram.messages[1].type == NLMSG_DONE);
    CHECK(datagram.messages[1].payload.empty());
}

TEST_CASE("the flags of a message are kept", "[netlink]") {
    std::vector<std::byte> bytes;
    message(bytes, kNewNeigh, 5);
    message(bytes, kNewNeigh, 5, 0, NLM_F_DUMP_INTR | NLM_F_MULTI);
    const NetlinkDatagram datagram = parseNetlinkDatagram(bytes);
    REQUIRE(datagram.messages.size() == 2);
    CHECK(datagram.messages[0].flags == 0);
    CHECK(datagram.messages[1].flags == (NLM_F_DUMP_INTR | NLM_F_MULTI));
}

TEST_CASE("the sequence number of a message is kept", "[netlink]") {
    std::vector<std::byte> bytes;
    message(bytes, kNewNeigh, 5, 0, 0, 7);
    message(bytes, NLMSG_DONE, 4, 0, NLM_F_MULTI, 9);
    const NetlinkDatagram datagram = parseNetlinkDatagram(bytes);
    REQUIRE(datagram.messages.size() == 2);
    CHECK(datagram.messages[0].seq == 7);
    CHECK(datagram.messages[1].seq == 9);
}

TEST_CASE("the error that ends a dump is the errno in its payload", "[netlink]") {
    std::vector<std::byte> bytes;
    put<int32_t>(bytes, -ENOMEM);
    CHECK(dumpError(NetlinkMessage{.type = NLMSG_DONE, .payload = bytes}) == -ENOMEM);
    bytes.assign(sizeof(int32_t), std::byte{0});
    CHECK(dumpError(NetlinkMessage{.type = NLMSG_DONE, .payload = bytes}) == 0);
    CHECK(dumpError(NetlinkMessage{.type = NLMSG_DONE, .payload = {}}) == 0);
}

TEST_CASE("a damaged datagram keeps the messages before the damage", "[netlink]") {
    std::vector<std::byte> good;
    message(good, kNewNeigh, 4);

    SECTION("a truncated header") {
        std::vector<std::byte> bytes = good;
        bytes.insert(bytes.end(), 7, std::byte{0});
        const NetlinkDatagram datagram = parseNetlinkDatagram(bytes);
        CHECK(datagram.messages.size() == 1);
        CHECK(datagram.malformed);
    }
    SECTION("a length below the header") {
        std::vector<std::byte> bytes = good;
        message(bytes, kNewNeigh, 4, 8);
        const NetlinkDatagram datagram = parseNetlinkDatagram(bytes);
        CHECK(datagram.messages.size() == 1);
        CHECK(datagram.malformed);
    }
    SECTION("a length beyond the datagram") {
        std::vector<std::byte> bytes = good;
        message(bytes, kNewNeigh, 4, 400);
        const NetlinkDatagram datagram = parseNetlinkDatagram(bytes);
        CHECK(datagram.messages.size() == 1);
        CHECK(datagram.malformed);
    }
    SECTION("an empty datagram") {
        const NetlinkDatagram datagram = parseNetlinkDatagram({});
        CHECK(datagram.messages.empty());
        CHECK_FALSE(datagram.malformed);
    }
}

TEST_CASE("the last message needs no padding", "[netlink]") {
    std::vector<std::byte> bytes;
    message(bytes, kNewNeigh, 5);
    bytes.resize(21);
    const NetlinkDatagram datagram = parseNetlinkDatagram(bytes);
    CHECK(datagram.messages.size() == 1);
    CHECK_FALSE(datagram.malformed);
}

TEST_CASE("attributes are read in order, padding skipped", "[netlink]") {
    std::vector<std::byte> bytes;
    attr(bytes, 1, 4);
    attr(bytes, 2, 6);
    attr(bytes, 3 | 0x8000, 0);
    const auto parsed = parseNetlinkAttrs(bytes);
    REQUIRE(parsed.has_value());
    const std::vector<NetlinkAttr> attrs = parsed.value_or(std::vector<NetlinkAttr>{});
    REQUIRE(attrs.size() == 3);
    CHECK(attrs[0].type == 1);
    CHECK(attrs[0].data.size() == 4);
    CHECK(attrs[1].type == 2);
    CHECK(attrs[1].data.size() == 6);
    // The flag bits are not part of the type.
    CHECK(attrs[2].type == 3);
    CHECK(attrs[2].data.empty());
}

TEST_CASE("damaged attributes are refused", "[netlink]") {
    SECTION("a truncated header") {
        std::vector<std::byte> bytes(3, std::byte{0});
        CHECK_FALSE(parseNetlinkAttrs(bytes).has_value());
    }
    SECTION("a length below the header") {
        std::vector<std::byte> bytes;
        attr(bytes, 1, 4, 2);
        CHECK_FALSE(parseNetlinkAttrs(bytes).has_value());
    }
    SECTION("a length beyond the bytes") {
        std::vector<std::byte> bytes;
        attr(bytes, 1, 4, 40);
        CHECK_FALSE(parseNetlinkAttrs(bytes).has_value());
    }
    SECTION("no bytes are no attributes") {
        const auto attrs = parseNetlinkAttrs({});
        REQUIRE(attrs.has_value());
        CHECK(attrs.value_or(std::vector<NetlinkAttr>{1}).empty());
    }
}

TEST_CASE("a neighbour dump ends with a message that says so", "[netlink]") {
    auto loop = Uloop::create();
    REQUIRE(loop.has_value());
    bool done = false;
    int overruns = 0;
    const std::array<unsigned, 1> groups = {kGroupNeigh};
    auto socket = NetlinkSocket::create(
        NETLINK_ROUTE, groups,
        [&](const NetlinkMessage& received) {
            if (received.type == NLMSG_DONE) {
                done = true;
            }
        },
        [&] { ++overruns; });
    REQUIRE(socket.has_value());
    REQUIRE((*socket)->requestDump(kGetNeigh, AF_INET, sizeof(ndmsg)).has_value());
    CHECK(test::runUntil([&] { return done; }));
    CHECK(overruns == 0);
    CHECK((*socket)->damaged() == 0);
    CHECK((*socket)->kernelErrors() == 0);
}

TEST_CASE("a long dump is read in pieces", "[netlink]") {
    auto loop = Uloop::create();
    REQUIRE(loop.has_value());
    int messages = 0;
    auto socket = NetlinkSocket::create(
        NETLINK_ROUTE, {}, [&](const NetlinkMessage& /*message*/) { ++messages; }, [] {});
    REQUIRE(socket.has_value());
    // Six datagrams of 16 KiB with a message each, of which a piece has four.
    std::array<int, 2> ends{};
    REQUIRE(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, ends.data()) == 0);
    std::vector<std::byte> datagram(size_t{16} * 1024);
    const nlmsghdr header{.nlmsg_len = static_cast<uint32_t>(datagram.size()),
                          .nlmsg_type = kNewNeigh,
                          .nlmsg_flags = 0,
                          .nlmsg_seq = 0,
                          .nlmsg_pid = 0};
    std::memcpy(datagram.data(), &header, sizeof(header));
    for (int i = 0; i < 6; ++i) {
        REQUIRE(write(ends[1], datagram.data(), datagram.size()) == std::ssize(datagram));
    }
    NetlinkSocketTest::readFrom(**socket, ends[0]);
    NetlinkSocketTest::readable(**socket);
    CHECK(messages == 4);
    NetlinkSocketTest::readable(**socket);
    CHECK(messages == 6);
    CHECK((*socket)->damaged() == 0);
    close(ends[0]);
    close(ends[1]);
}

TEST_CASE("the end of a dump carries the sequence number of its request", "[netlink]") {
    auto loop = Uloop::create();
    REQUIRE(loop.has_value());
    std::vector<uint32_t> ended;
    const std::array<unsigned, 1> groups = {kGroupNeigh};
    auto socket = NetlinkSocket::create(
        NETLINK_ROUTE, groups,
        [&](const NetlinkMessage& received) {
            if (received.type == NLMSG_DONE) {
                ended.push_back(received.seq);
            }
        },
        [] {});
    REQUIRE(socket.has_value());
    const auto first = (*socket)->requestDump(kGetNeigh, AF_INET, sizeof(ndmsg));
    REQUIRE(first.has_value());
    REQUIRE(test::runUntil([&] { return !ended.empty(); }));
    CHECK(ended == std::vector<uint32_t>{*first});
    const auto second = (*socket)->requestDump(kGetNeigh, AF_INET, sizeof(ndmsg));
    CHECK(second.value_or(*first) != *first);
}

TEST_CASE("a request with its own flags and body is sent as it is", "[netlink]") {
    auto loop = Uloop::create();
    REQUIRE(loop.has_value());
    bool done = false;
    const std::array<unsigned, 1> groups = {kGroupNeigh};
    auto socket = NetlinkSocket::create(
        NETLINK_ROUTE, groups,
        [&](const NetlinkMessage& received) { done = done || received.type == NLMSG_DONE; }, [] {});
    REQUIRE(socket.has_value());
    // A dump of the bridge entries, written out: the family is the first byte of the body.
    std::vector<std::byte> body(sizeof(ndmsg));
    body[0] = static_cast<std::byte>(AF_BRIDGE);
    REQUIRE((*socket)->send(kGetNeigh, NLM_F_REQUEST | NLM_F_DUMP, body).has_value());
    CHECK(test::runUntil([&] { return done; }));
    CHECK((*socket)->damaged() == 0);
    CHECK((*socket)->kernelErrors() == 0);
}

TEST_CASE("a link dump returns the links, loopback among them", "[netlink]") {
    auto loop = Uloop::create();
    REQUIRE(loop.has_value());
    bool done = false;
    int links = 0;
    const std::array<unsigned, 1> groups = {RTNLGRP_LINK};
    auto socket = NetlinkSocket::create(
        NETLINK_ROUTE, groups,
        [&](const NetlinkMessage& received) {
            if (received.type == RTM_NEWLINK) {
                ++links;
            } else if (received.type == NLMSG_DONE) {
                done = true;
            }
        },
        [] {});
    REQUIRE(socket.has_value());
    REQUIRE((*socket)->requestDump(RTM_GETLINK, AF_UNSPEC, sizeof(ifinfomsg)).has_value());
    CHECK(test::runUntil([&] { return done; }));
    CHECK(links >= 1);
    CHECK((*socket)->damaged() == 0);
    CHECK((*socket)->kernelErrors() == 0);
}

TEST_CASE("a protocol that the kernel does not have is refused with a reason", "[netlink]") {
    auto loop = Uloop::create();
    REQUIRE(loop.has_value());
    // The last protocol number that Linux accepts is not assigned to anything.
    const auto socket =
        NetlinkSocket::create(MAX_LINKS - 1, {}, [](const NetlinkMessage&) {}, [] {});
    REQUIRE_FALSE(socket.has_value());
    CHECK(socket.error().starts_with("cannot open a netlink socket"));
}

}  // namespace
}  // namespace marmot
