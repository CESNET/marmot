#include "snmp/snapshot.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/link_state.h"
#include "snmp/message.h"
#include "snmp/oid.h"
#include "snmp/test_agent.h"

namespace marmot::snmp {
namespace {

using fake::integerValue;
using fake::numberValue;
using fake::textValue;

/// Adds the row of @p column with the index @p suffix to the snapshot.
void add(Snapshot& snapshot, Column column, std::vector<uint32_t> suffix, Value value) {
    Oid oid = columnOid(column);
    oid.ids.insert(oid.ids.end(), suffix.begin(), suffix.end());
    snapshot.rows[static_cast<size_t>(column)].push_back(
        VarBind{.oid = std::move(oid), .value = std::move(value)});
}

/// Adds all the required columns for the interface @p index.
void addInterface(Snapshot& snapshot, uint32_t index, int32_t type, const std::string& name) {
    add(snapshot, Column::kIfType, {index}, integerValue(type));
    add(snapshot, Column::kIfOperStatus, {index}, integerValue(1));
    add(snapshot, Column::kIfInErrors, {index}, numberValue(ValueType::kCounter32, 3));
    add(snapshot, Column::kIfOutErrors, {index}, numberValue(ValueType::kCounter32, 4));
    add(snapshot, Column::kIfName, {index}, textValue(name));
    add(snapshot, Column::kHcInOctets, {index}, numberValue(ValueType::kCounter64, 1000));
    add(snapshot, Column::kHcInUcastPkts, {index}, numberValue(ValueType::kCounter64, 10));
    add(snapshot, Column::kHcInMulticast, {index}, numberValue(ValueType::kCounter64, 2));
    add(snapshot, Column::kHcInBroadcast, {index}, numberValue(ValueType::kCounter64, 1));
    add(snapshot, Column::kHcOutOctets, {index}, numberValue(ValueType::kCounter64, 2000));
    add(snapshot, Column::kHcOutUcastPkts, {index}, numberValue(ValueType::kCounter64, 20));
    add(snapshot, Column::kHcOutMulticast, {index}, numberValue(ValueType::kCounter64, 5));
    add(snapshot, Column::kHcOutBroadcast, {index}, numberValue(ValueType::kCounter64, 7));
    add(snapshot, Column::kIfHighSpeed, {index}, numberValue(ValueType::kGauge32, 1000));
}

/// Returns a snapshot of a switch with the Ethernet ports 1 and 2 and the loopback 3, the bridge
/// ports 11 and 12 on the ports 1 and 2.
Snapshot basic() {
    Snapshot snapshot;
    snapshot.scalars = {
        VarBind{.oid = scalarOids()[0], .value = textValue("core")},
        VarBind{.oid = scalarOids()[1], .value = numberValue(ValueType::kTimeTicks, 12345)},
        VarBind{.oid = scalarOids()[2],
                .value = textValue(std::string("\x02\x00\x00\x00\x00\x99", 6))},
    };
    addInterface(snapshot, 1, 6, "Gi1");
    addInterface(snapshot, 2, 6, "Gi2");
    addInterface(snapshot, 3, 24, "lo");
    add(snapshot, Column::kBasePortIfIndex, {11}, integerValue(1));
    add(snapshot, Column::kBasePortIfIndex, {12}, integerValue(2));
    return snapshot;
}

/// Adds an FDB entry of the table of the Q-BRIDGE-MIB or the BRIDGE-MIB: its port and its status.
void addFdb(Snapshot& snapshot, bool qbridge, const std::vector<uint32_t>& suffix, Value port,
            int32_t status = 3) {
    add(snapshot, qbridge ? Column::kFdbQBridge : Column::kFdbBridge, suffix, std::move(port));
    add(snapshot, qbridge ? Column::kFdbQBridgeStatus : Column::kFdbBridgeStatus, suffix,
        integerValue(status));
}

/// Finds the port with the ifIndex @p index.
const PortData* port(const PollResult& result, uint32_t index) {
    const auto found = std::ranges::find(result.ports, index, &PortData::if_index);
    return found == result.ports.end() ? nullptr : &*found;
}

MacAddr mac(uint8_t last) {
    MacAddr out;
    out.bytes = {0x02, 0, 0, 0, 0, last};
    return out;
}

TEST_CASE("a poll gives the ports with link, counters and the switch data", "[snmp_snapshot]") {
    Snapshot snapshot = basic();
    snapshot.uptime_at = TimePoint{} + std::chrono::seconds{77};
    const PollResult result = buildResult(snapshot);
    CHECK(result.warnings.empty());
    CHECK(result.sys_name == "core");
    CHECK(result.uptime_ticks == 12345);
    CHECK(result.uptime_at == snapshot.uptime_at);
    CHECK(result.bridge_mac.value_or(MacAddr{}).bytes == mac(0x99).bytes);
    // The loopback is not Ethernet.
    REQUIRE(result.ports.size() == 2);
    const PortData* first = port(result, 1);
    REQUIRE(first != nullptr);
    CHECK(first->name == "Gi1");
    CHECK(first->link.carrier);
    CHECK(first->link.speed_mbps == 1000);
    CHECK(first->link.duplex == Duplex::kUnknown);
    CHECK(first->counters.rx_bytes == 1000);
    CHECK(first->counters.tx_bytes == 2000);
    CHECK(first->counters.rx_packets == 13);
    CHECK(first->counters.tx_packets == 32);
    CHECK(first->counters.rx_errors == 3);
    CHECK(first->counters.tx_errors == 4);
    CHECK(first->counters.epoch == 0);
    CHECK(first->neighbor.empty());
}

TEST_CASE("the link is down unless ifOperStatus is up and the duplex follows the MIB",
          "[snmp_snapshot]") {
    Snapshot snapshot = basic();
    snapshot.rows[static_cast<size_t>(Column::kIfOperStatus)][1].value = integerValue(2);
    add(snapshot, Column::kDuplex, {1}, integerValue(3));
    add(snapshot, Column::kDuplex, {2}, integerValue(2));
    PollResult result = buildResult(snapshot);
    REQUIRE(result.ports.size() == 2);
    CHECK(port(result, 1)->link.carrier);
    CHECK(port(result, 1)->link.duplex == Duplex::kFull);
    CHECK_FALSE(port(result, 2)->link.carrier);
    CHECK(port(result, 2)->link.duplex == Duplex::kHalf);
    snapshot.rows[static_cast<size_t>(Column::kDuplex)][0].value = integerValue(1);
    result = buildResult(snapshot);
    CHECK(port(result, 1)->link.duplex == Duplex::kUnknown);
}

TEST_CASE("a switch without a required column has no ports and a warning", "[snmp_snapshot]") {
    for (const ColumnInfo& info : columnInfos()) {
        if (!info.required) {
            continue;
        }
        Snapshot snapshot = basic();
        snapshot.rows[static_cast<size_t>(info.column)].clear();
        const PollResult result = buildResult(snapshot);
        CHECK(result.ports.empty());
        REQUIRE(result.warnings.size() == 1);
        CHECK(result.warnings[0].find(info.name) != std::string::npos);
        // The data of the switch is still there.
        CHECK(result.sys_name == "core");
    }
}

TEST_CASE("a port without a value of the right type in a required column is skipped",
          "[snmp_snapshot]") {
    for (const ColumnInfo& info : columnInfos()) {
        if (!info.required || info.column == Column::kIfType) {
            continue;
        }
        Snapshot snapshot = basic();
        auto& rows = snapshot.rows[static_cast<size_t>(info.column)];
        // The row of the second interface is missing.
        rows.erase(
            std::ranges::find_if(rows, [](const VarBind& row) { return row.oid.ids.back() == 2; }));
        PollResult result = buildResult(snapshot);
        REQUIRE(result.ports.size() == 1);
        CHECK(result.ports[0].if_index == 1);
        // Or it has a value of another type.
        snapshot = basic();
        snapshot.rows[static_cast<size_t>(info.column)][1].value =
            fake::numberValue(ValueType::kNoSuchInstance);
        result = buildResult(snapshot);
        REQUIRE(result.ports.size() == 1);
        CHECK(result.ports[0].if_index == 1);
    }
}

TEST_CASE("a port with an empty name is skipped", "[snmp_snapshot]") {
    Snapshot snapshot = basic();
    snapshot.rows[static_cast<size_t>(Column::kIfName)][0].value = textValue("");
    const PollResult result = buildResult(snapshot);
    REQUIRE(result.ports.size() == 1);
    CHECK(result.ports[0].if_index == 2);
}

TEST_CASE("the scalars of another type are left out", "[snmp_snapshot]") {
    Snapshot snapshot = basic();
    snapshot.scalars[0].value = integerValue(1);
    snapshot.scalars[1].value = textValue("x");
    snapshot.scalars[2].value = textValue("short");
    PollResult result = buildResult(snapshot);
    CHECK(result.sys_name.empty());
    CHECK_FALSE(result.uptime_ticks.has_value());
    CHECK_FALSE(result.bridge_mac.has_value());
    CHECK(result.ports.size() == 2);
    snapshot.scalars.clear();
    result = buildResult(snapshot);
    CHECK(result.sys_name.empty());
    CHECK(result.ports.size() == 2);
}

TEST_CASE("the Q-BRIDGE FDB maps the bridge ports to interfaces and skips what it cannot",
          "[snmp_snapshot]") {
    Snapshot snapshot = basic();
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 1}, integerValue(11));
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 2}, integerValue(12));
    // On the CPU port, which has no bridge port, on an unmapped port, of a wrong index.
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 3}, integerValue(0));
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 4}, integerValue(99));
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 300, 5}, integerValue(11));
    addFdb(snapshot, true, {2, 0, 0, 0, 0, 6}, integerValue(11));
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 7}, textValue("x"));
    // The BRIDGE-MIB table is not read when there are Q-BRIDGE rows.
    addFdb(snapshot, false, {2, 0, 0, 0, 0, 8}, integerValue(11));
    const PollResult result = buildResult(snapshot);
    CHECK(result.fdb_usable);
    REQUIRE(result.fdb.size() == 2);
    CHECK(result.fdb[0].mac.bytes == mac(1).bytes);
    CHECK(result.fdb[0].if_index == 1);
    CHECK(result.fdb[1].mac.bytes == mac(2).bytes);
    CHECK(result.fdb[1].if_index == 2);
}

TEST_CASE("the entries of the FDB with a valid status count, joined by the whole index",
          "[snmp_snapshot]") {
    Snapshot snapshot = basic();
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 1}, integerValue(11), 3);
    // Invalid is dropped, self, mgmt and other are kept as static entries.
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 2}, integerValue(11), 2);
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 3}, integerValue(11), 4);
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 4}, integerValue(11), 5);
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 5}, integerValue(11), 1);
    // The same address in another FDB is another entry: learned there, invalid here.
    add(snapshot, Column::kFdbQBridge, {7, 2, 0, 0, 0, 0, 6}, integerValue(12));
    add(snapshot, Column::kFdbQBridgeStatus, {8, 2, 0, 0, 0, 0, 6}, integerValue(3));
    // An out of range status and a missing one give no row.
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 8}, integerValue(11), 7);
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 9}, integerValue(11), 0);
    add(snapshot, Column::kFdbQBridge, {1, 2, 0, 0, 0, 0, 10}, integerValue(11));
    add(snapshot, Column::kFdbQBridge, {1, 2, 0, 0, 0, 0, 11}, integerValue(11));
    add(snapshot, Column::kFdbQBridgeStatus, {1, 2, 0, 0, 0, 0, 11}, textValue("3"));
    const PollResult result = buildResult(snapshot);
    // The learned one, and the static ones (self, mgmt, other) that are marked so.
    REQUIRE(result.fdb.size() == 4);
    CHECK(result.fdb[0].mac.bytes == mac(1).bytes);
    CHECK(result.fdb[0].learned);
    for (size_t i = 1; i < 4; ++i) {
        CHECK_FALSE(result.fdb[i].learned);
    }
    CHECK(result.fdb[1].mac.bytes == mac(3).bytes);
    CHECK(result.fdb[2].mac.bytes == mac(4).bytes);
    CHECK(result.fdb[3].mac.bytes == mac(5).bytes);
    CHECK(result.warnings.empty());
}

TEST_CASE("an FDB with ports and no status gives no entries and a note", "[snmp_snapshot]") {
    Snapshot snapshot = basic();
    add(snapshot, Column::kFdbQBridge, {1, 2, 0, 0, 0, 0, 1}, integerValue(11));
    PollResult result = buildResult(snapshot);
    CHECK(result.fdb.empty());
    REQUIRE(result.warnings.size() == 1);
    CHECK(result.warnings[0].find("dot1qTpFdbStatus") != std::string::npos);
    CHECK(result.ports.size() == 2);
    // The status of the other table does not count.
    snapshot = basic();
    add(snapshot, Column::kFdbBridge, {2, 0, 0, 0, 0, 1}, integerValue(11));
    add(snapshot, Column::kFdbQBridgeStatus, {1, 2, 0, 0, 0, 0, 1}, integerValue(3));
    result = buildResult(snapshot);
    CHECK(result.fdb.empty());
    CHECK(result.warnings.size() == 1);
}

TEST_CASE("an empty FDB gives no note", "[snmp_snapshot]") {
    const PollResult result = buildResult(basic());
    CHECK(result.fdb.empty());
    CHECK(result.warnings.empty());
}

TEST_CASE("the BRIDGE-MIB FDB is read when there are no Q-BRIDGE rows", "[snmp_snapshot]") {
    Snapshot snapshot = basic();
    addFdb(snapshot, false, {2, 0, 0, 0, 0, 8}, integerValue(12));
    const PollResult result = buildResult(snapshot);
    REQUIRE(result.fdb.size() == 1);
    CHECK(result.fdb[0].mac.bytes == mac(8).bytes);
    CHECK(result.fdb[0].if_index == 2);
}

TEST_CASE("a cut or failed FDB gives no rows, but the ports stay", "[snmp_snapshot]") {
    Snapshot snapshot = basic();
    addFdb(snapshot, true, {1, 2, 0, 0, 0, 0, 1}, integerValue(11));
    snapshot.fdb_capped = true;
    PollResult result = buildResult(snapshot);
    CHECK_FALSE(result.fdb_usable);
    CHECK(result.fdb.empty());
    CHECK(result.ports.size() == 2);
    snapshot.fdb_capped = false;
    snapshot.fdb_failed = true;
    result = buildResult(snapshot);
    CHECK_FALSE(result.fdb_usable);
    CHECK(result.fdb.empty());
    CHECK(result.ports.size() == 2);
}

TEST_CASE("an FDB without a bridge port table gives no rows", "[snmp_snapshot]") {
    Snapshot snapshot = basic();
    snapshot.rows[static_cast<size_t>(Column::kBasePortIfIndex)].clear();
    addFdb(snapshot, false, {2, 0, 0, 0, 0, 8}, integerValue(12));
    const PollResult result = buildResult(snapshot);
    CHECK(result.fdb_usable);
    CHECK(result.fdb.empty());
}

TEST_CASE("the LLDP neighbor of a port is the first one, through the bridge port",
          "[snmp_snapshot]") {
    Snapshot snapshot = basic();
    add(snapshot, Column::kLldpName, {0, 11, 1}, textValue("ap-1"));
    add(snapshot, Column::kLldpName, {0, 11, 2}, textValue("ap-2"));
    // An unmapped port, a wrong index, a value of another type.
    add(snapshot, Column::kLldpName, {0, 55, 1}, textValue("lost"));
    add(snapshot, Column::kLldpName, {0, 12}, textValue("short"));
    add(snapshot, Column::kLldpName, {0, 12, 1}, integerValue(5));
    const PollResult result = buildResult(snapshot);
    CHECK(port(result, 1)->neighbor == "ap-1");
    CHECK(port(result, 2)->neighbor.empty());
}

}  // namespace
}  // namespace marmot::snmp
