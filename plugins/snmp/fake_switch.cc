#include "snmp/fake_switch.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "core/address.h"
#include "snmp/message.h"
#include "snmp/oid.h"
#include "snmp/snapshot.h"
#include "snmp/test_agent.h"

namespace marmot::snmp::fake {
namespace {

/// Returns the OID of the row with @p suffix in @p column.
Oid rowOid(Column column, const std::vector<uint32_t>& suffix) {
    Oid out = columnOid(column);
    out.ids.insert(out.ids.end(), suffix.begin(), suffix.end());
    return out;
}

/// Returns the index of the FDB entry of @p mac, behind @p prefix.
std::vector<uint32_t> macIndex(std::vector<uint32_t> prefix, const MacAddr& mac) {
    prefix.insert(prefix.end(), mac.bytes.begin(), mac.bytes.end());
    return prefix;
}

}  // namespace

FakeSwitch makeSwitch(uint32_t count) {
    FakeSwitch out;
    out.bridge_mac.bytes = {0x02, 0x00, 0x00, 0x00, 0x01, 0x00};
    for (uint32_t i = 1; i <= count; ++i) {
        FakePort port;
        port.if_index = i;
        port.name = "Gi" + std::to_string(i);
        out.ports.push_back(std::move(port));
    }
    return out;
}

void serve(TestAgent& agent, const FakeSwitch& description) {
    auto& mib = agent.mib;
    mib.clear();
    mib[scalarOids()[0]] = textValue(description.sys_name);
    mib[scalarOids()[1]] = numberValue(ValueType::kTimeTicks, description.uptime_ticks);
    mib[scalarOids()[2]] = textValue(
        std::string(description.bridge_mac.bytes.begin(), description.bridge_mac.bytes.end()));
    for (const FakePort& port : description.ports) {
        const std::vector<uint32_t> row = {port.if_index};
        const auto counter64 = [](uint64_t number) {
            return numberValue(ValueType::kCounter64, number);
        };
        const auto counter32 = [](uint64_t number) {
            return numberValue(ValueType::kCounter32, number);
        };
        mib[rowOid(Column::kIfType, row)] = integerValue(6);
        mib[rowOid(Column::kIfOperStatus, row)] = integerValue(port.up ? 1 : 2);
        mib[rowOid(Column::kIfInErrors, row)] = counter32(port.rx_errors);
        mib[rowOid(Column::kIfOutErrors, row)] = counter32(port.tx_errors);
        mib[rowOid(Column::kIfName, row)] = textValue(port.name);
        if (port.counters) {
            mib[rowOid(Column::kHcInOctets, row)] = counter64(port.rx_bytes);
        }
        mib[rowOid(Column::kHcInUcastPkts, row)] = counter64(port.rx_packets);
        mib[rowOid(Column::kHcInMulticast, row)] = counter64(0);
        mib[rowOid(Column::kHcInBroadcast, row)] = counter64(0);
        mib[rowOid(Column::kHcOutOctets, row)] = counter64(port.tx_bytes);
        mib[rowOid(Column::kHcOutUcastPkts, row)] = counter64(port.tx_packets);
        mib[rowOid(Column::kHcOutMulticast, row)] = counter64(0);
        mib[rowOid(Column::kHcOutBroadcast, row)] = counter64(0);
        mib[rowOid(Column::kIfHighSpeed, row)] = numberValue(ValueType::kGauge32, port.speed_mbps);
        mib[rowOid(Column::kDuplex, row)] = integerValue(3);
        mib[rowOid(Column::kBasePortIfIndex, row)] =
            integerValue(static_cast<int32_t>(port.if_index));
        if (description.lldp && !port.neighbor.empty()) {
            mib[rowOid(Column::kLldpName, {0, port.if_index, 1})] = textValue(port.neighbor);
        }
    }
    for (const auto& [mac, bridge_port] : description.fdb) {
        int32_t code = 3;
        if (const auto given = description.status.find(mac); given != description.status.end()) {
            code = given->second;
        }
        if (std::ranges::find(description.invalid, mac) != description.invalid.end()) {
            code = 2;
        }
        const auto status = integerValue(code);
        const Column ports = description.qbridge ? Column::kFdbQBridge : Column::kFdbBridge;
        const Column states =
            description.qbridge ? Column::kFdbQBridgeStatus : Column::kFdbBridgeStatus;
        const auto index =
            macIndex(description.qbridge ? std::vector<uint32_t>{1} : std::vector<uint32_t>{}, mac);
        mib[rowOid(ports, index)] = integerValue(static_cast<int32_t>(bridge_port));
        if (description.fdb_status) {
            mib[rowOid(states, index)] = status;
        }
    }
    for (const auto& [mac, bridge_port] : description.fdb2) {
        const auto index = macIndex({2}, mac);
        mib[rowOid(Column::kFdbQBridge, index)] = integerValue(static_cast<int32_t>(bridge_port));
        mib[rowOid(Column::kFdbQBridgeStatus, index)] = integerValue(3);
    }
}

}  // namespace marmot::snmp::fake
