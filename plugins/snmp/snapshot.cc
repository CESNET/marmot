#include "snmp/snapshot.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/utf8.h"
#include "snmp/message.h"
#include "snmp/oid.h"

namespace marmot::snmp {
namespace {

/// The IF-MIB ifType of ethernetCsmacd.
constexpr int32_t kEthernet = 6;

/// The IF-MIB ifOperStatus of an interface that is up.
constexpr int32_t kOperUp = 1;

/// The values of dot3StatsDuplexStatus.
constexpr int32_t kDuplexHalf = 2;
constexpr int32_t kDuplexFull = 3;  ///< Full duplex.

/// The HC counter columns in the order that readPort() uses: the bytes and the three kinds of
/// packets in, then out.
constexpr std::array<Column, 8> kHcColumns = {
    Column::kHcInOctets,  Column::kHcInUcastPkts,  Column::kHcInMulticast,  Column::kHcInBroadcast,
    Column::kHcOutOctets, Column::kHcOutUcastPkts, Column::kHcOutMulticast, Column::kHcOutBroadcast,
};

/// The values by index, for the columns that have the ifIndex as the index.
using ByIndex = std::map<uint32_t, const Value*>;

/// Returns the part of the OID of @p row after the OID of @p column.
std::span<const uint32_t> indexOf(const VarBind& row, Column column) {
    const size_t skip = columnOid(column).ids.size();
    return std::span<const uint32_t>(row.oid.ids).subspan(skip);
}

/// Returns the rows of @p column with a single sub-identifier as the index, by that index.
ByIndex byIfIndex(const Snapshot& snapshot, Column column) {
    ByIndex out;
    for (const VarBind& row : snapshot.rows[static_cast<size_t>(column)]) {
        const auto index = indexOf(row, column);
        if (index.size() == 1) {
            out.emplace(index[0], &row.value);
        }
    }
    return out;
}

/// Returns the value of @p index if it is there and has the type @p type.
const Value* find(const ByIndex& values, uint32_t index, ValueType type) {
    const auto found = values.find(index);
    return found != values.end() && found->second->type == type ? found->second : nullptr;
}

/// Returns the MAC address in the last six sub-identifiers of @p index, if they are bytes.
std::optional<MacAddr> macOf(std::span<const uint32_t> index) {
    if (index.size() < 6) {
        return std::nullopt;
    }
    MacAddr mac;
    const auto bytes = index.last(6);
    for (size_t i = 0; i < 6; ++i) {
        if (bytes[i] > 0xff) {
            return std::nullopt;
        }
        mac.bytes[i] = static_cast<uint8_t>(bytes[i]);
    }
    return mac;
}

/// Returns the ifIndex of each bridge port.
std::map<uint32_t, uint32_t> bridgePorts(const Snapshot& snapshot) {
    std::map<uint32_t, uint32_t> out;
    for (const auto& [port, value] : byIfIndex(snapshot, Column::kBasePortIfIndex)) {
        if (value->type == ValueType::kInteger && value->integer > 0) {
            out.emplace(port, static_cast<uint32_t>(value->integer));
        }
    }
    return out;
}

/// Returns the name of the first LLDP neighbor of each interface, by ifIndex.
std::map<uint32_t, std::string> neighborsOf(const Snapshot& snapshot,
                                            const std::map<uint32_t, uint32_t>& ports) {
    std::map<uint32_t, std::string> out;
    for (const VarBind& row : snapshot.rows[static_cast<size_t>(Column::kLldpName)]) {
        const auto index = indexOf(row, Column::kLldpName);
        if (index.size() != 3 || row.value.type != ValueType::kOctetString) {
            continue;
        }
        // The rows are in the order of the MIB, so the first one of a port has the lowest index.
        const auto port = ports.find(index[1]);
        if (port != ports.end()) {
            out.emplace(port->second, row.value.bytes);
        }
    }
    return out;
}

/// The value of dot1qTpFdbStatus and dot1dTpFdbStatus of an address that was learned.
constexpr int32_t kFdbLearned = 3;

/// Tells whether @p status is a defined value other (1), learned (3), self (4) or mgmt (5), and
/// not invalid (2) or something else.
bool validFdbStatus(int32_t status) { return status == 1 || (status >= 3 && status <= 5); }

/// Returns the addresses of the FDB with a valid status on the ports that map to an ifIndex, and
/// adds a warning to @p warnings if there are ports but no status column.
std::vector<FdbRow> fdbRows(const Snapshot& snapshot, const std::map<uint32_t, uint32_t>& ports,
                            std::vector<std::string>& warnings) {
    const bool qbridge = !snapshot.rows[static_cast<size_t>(Column::kFdbQBridge)].empty();
    const Column column = qbridge ? Column::kFdbQBridge : Column::kFdbBridge;
    const Column status_column = qbridge ? Column::kFdbQBridgeStatus : Column::kFdbBridgeStatus;
    // The index is the MAC, behind the FDB id in the Q-BRIDGE table.
    const size_t index_size = qbridge ? 7 : 6;
    std::map<std::vector<uint32_t>, int32_t> statuses;
    for (const VarBind& row : snapshot.rows[static_cast<size_t>(status_column)]) {
        const auto index = indexOf(row, status_column);
        if (index.size() == index_size && row.value.type == ValueType::kInteger &&
            validFdbStatus(row.value.integer)) {
            statuses.emplace(std::vector<uint32_t>(index.begin(), index.end()), row.value.integer);
        }
    }
    const auto& rows = snapshot.rows[static_cast<size_t>(column)];
    if (snapshot.rows[static_cast<size_t>(status_column)].empty() && !rows.empty()) {
        warnings.push_back(std::string("the switch has no ") +
                           std::string(columnInfos()[static_cast<size_t>(status_column)].name) +
                           ", so no device is attached");
        return {};
    }
    std::vector<FdbRow> out;
    for (const VarBind& row : rows) {
        const auto index = indexOf(row, column);
        if (index.size() != index_size || row.value.type != ValueType::kInteger ||
            row.value.integer <= 0) {
            continue;
        }
        const auto status = statuses.find(std::vector<uint32_t>(index.begin(), index.end()));
        const auto mac = macOf(index);
        const auto port = ports.find(static_cast<uint32_t>(row.value.integer));
        if (status != statuses.end() && mac && port != ports.end()) {
            out.push_back(FdbRow{
                .mac = *mac, .if_index = port->second, .learned = status->second == kFdbLearned});
        }
    }
    return out;
}

}  // namespace

const std::array<ColumnInfo, kColumnCount>& columnInfos() {
    static const std::array<ColumnInfo, kColumnCount> kInfos = {{
        {.column = Column::kIfType,
         .oid = "1.3.6.1.2.1.2.2.1.3",
         .name = "ifType",
         .required = true},
        {.column = Column::kIfOperStatus,
         .oid = "1.3.6.1.2.1.2.2.1.8",
         .name = "ifOperStatus",
         .required = true},
        {.column = Column::kIfInErrors,
         .oid = "1.3.6.1.2.1.2.2.1.14",
         .name = "ifInErrors",
         .required = true},
        {.column = Column::kIfOutErrors,
         .oid = "1.3.6.1.2.1.2.2.1.20",
         .name = "ifOutErrors",
         .required = true},
        {.column = Column::kIfName,
         .oid = "1.3.6.1.2.1.31.1.1.1.1",
         .name = "ifName",
         .required = true},
        {.column = Column::kHcInOctets,
         .oid = "1.3.6.1.2.1.31.1.1.1.6",
         .name = "ifHCInOctets",
         .required = true},
        {.column = Column::kHcInUcastPkts,
         .oid = "1.3.6.1.2.1.31.1.1.1.7",
         .name = "ifHCInUcastPkts",
         .required = true},
        {.column = Column::kHcInMulticast,
         .oid = "1.3.6.1.2.1.31.1.1.1.8",
         .name = "ifHCInMulticastPkts",
         .required = true},
        {.column = Column::kHcInBroadcast,
         .oid = "1.3.6.1.2.1.31.1.1.1.9",
         .name = "ifHCInBroadcastPkts",
         .required = true},
        {.column = Column::kHcOutOctets,
         .oid = "1.3.6.1.2.1.31.1.1.1.10",
         .name = "ifHCOutOctets",
         .required = true},
        {.column = Column::kHcOutUcastPkts,
         .oid = "1.3.6.1.2.1.31.1.1.1.11",
         .name = "ifHCOutUcastPkts",
         .required = true},
        {.column = Column::kHcOutMulticast,
         .oid = "1.3.6.1.2.1.31.1.1.1.12",
         .name = "ifHCOutMulticastPkts",
         .required = true},
        {.column = Column::kHcOutBroadcast,
         .oid = "1.3.6.1.2.1.31.1.1.1.13",
         .name = "ifHCOutBroadcastPkts",
         .required = true},
        {.column = Column::kIfHighSpeed,
         .oid = "1.3.6.1.2.1.31.1.1.1.15",
         .name = "ifHighSpeed",
         .required = true},
        {.column = Column::kDuplex,
         .oid = "1.3.6.1.2.1.10.7.2.1.19",
         .name = "dot3StatsDuplexStatus",
         .required = false},
        {.column = Column::kBasePortIfIndex,
         .oid = "1.3.6.1.2.1.17.1.4.1.2",
         .name = "dot1dBasePortIfIndex",
         .required = false},
        {.column = Column::kFdbQBridge,
         .oid = "1.3.6.1.2.1.17.7.1.2.2.1.2",
         .name = "dot1qTpFdbPort",
         .required = false},
        {.column = Column::kFdbQBridgeStatus,
         .oid = "1.3.6.1.2.1.17.7.1.2.2.1.3",
         .name = "dot1qTpFdbStatus",
         .required = false},
        {.column = Column::kFdbBridge,
         .oid = "1.3.6.1.2.1.17.4.3.1.2",
         .name = "dot1dTpFdbPort",
         .required = false},
        {.column = Column::kFdbBridgeStatus,
         .oid = "1.3.6.1.2.1.17.4.3.1.3",
         .name = "dot1dTpFdbStatus",
         .required = false},
        {.column = Column::kLldpName,
         .oid = "1.0.8802.1.1.2.1.4.1.1.9",
         .name = "lldpRemSysName",
         .required = false},
    }};
    return kInfos;
}

const Oid& columnOid(Column column) {
    static const std::array<Oid, kColumnCount> kOids = [] {
        std::array<Oid, kColumnCount> out;
        for (const ColumnInfo& info : columnInfos()) {
            out[static_cast<size_t>(info.column)] = Oid::parse(info.oid).value_or(Oid{});
        }
        return out;
    }();
    return kOids[static_cast<size_t>(column)];
}

const std::vector<Oid>& scalarOids() {
    static const std::vector<Oid> kOids = {
        Oid::parse("1.3.6.1.2.1.1.5.0").value_or(Oid{}),
        Oid::parse("1.3.6.1.2.1.1.3.0").value_or(Oid{}),
        Oid::parse("1.3.6.1.2.1.17.1.1.0").value_or(Oid{}),
    };
    return kOids;
}

namespace {

/// The tables of the interfaces, by ifIndex.
struct Tables {
    /// Reads the tables of @p snapshot.
    explicit Tables(const Snapshot& snapshot)
        : types(byIfIndex(snapshot, Column::kIfType)),
          oper(byIfIndex(snapshot, Column::kIfOperStatus)),
          in_errors(byIfIndex(snapshot, Column::kIfInErrors)),
          out_errors(byIfIndex(snapshot, Column::kIfOutErrors)),
          names(byIfIndex(snapshot, Column::kIfName)),
          high_speed(byIfIndex(snapshot, Column::kIfHighSpeed)),
          duplex(byIfIndex(snapshot, Column::kDuplex)),
          bridge_ports(bridgePorts(snapshot)),
          neighbors(neighborsOf(snapshot, bridge_ports)) {
        for (size_t i = 0; i < kHcColumns.size(); ++i) {
            hc[i] = byIfIndex(snapshot, kHcColumns[i]);
        }
    }

    ByIndex types;                              ///< ifType.
    ByIndex oper;                               ///< ifOperStatus.
    ByIndex in_errors;                          ///< ifInErrors.
    ByIndex out_errors;                         ///< ifOutErrors.
    ByIndex names;                              ///< ifName.
    ByIndex high_speed;                         ///< ifHighSpeed.
    ByIndex duplex;                             ///< dot3StatsDuplexStatus.
    std::array<ByIndex, 8> hc;                  ///< The HC columns in the order of kHcColumns.
    std::map<uint32_t, uint32_t> bridge_ports;  ///< The ifIndex of each bridge port.
    std::map<uint32_t, std::string> neighbors;  ///< The LLDP name of each interface.
};

/// Returns the duplex mode of the value @p mode of dot3StatsDuplexStatus.
Duplex duplexOf(int32_t mode) {
    if (mode == kDuplexFull) {
        return Duplex::kFull;
    }
    return mode == kDuplexHalf ? Duplex::kHalf : Duplex::kUnknown;
}

/// Reads the port @p index, or returns std::nullopt if it is not Ethernet or lacks a value.
std::optional<PortData> readPort(const Tables& tables, uint32_t index) {
    const Value* type = find(tables.types, index, ValueType::kInteger);
    const Value* status = find(tables.oper, index, ValueType::kInteger);
    const Value* in_err = find(tables.in_errors, index, ValueType::kCounter32);
    const Value* out_err = find(tables.out_errors, index, ValueType::kCounter32);
    const Value* name = find(tables.names, index, ValueType::kOctetString);
    const Value* speed = find(tables.high_speed, index, ValueType::kGauge32);
    std::array<uint64_t, 8> hc{};
    bool complete = type != nullptr && type->integer == kEthernet && status != nullptr &&
                    in_err != nullptr && out_err != nullptr && name != nullptr &&
                    !name->bytes.empty() && speed != nullptr;
    for (size_t i = 0; i < hc.size(); ++i) {
        const Value* counter = find(tables.hc[i], index, ValueType::kCounter64);
        complete = complete && counter != nullptr;
        hc[i] = counter != nullptr ? counter->number : 0;
    }
    if (!complete) {
        return std::nullopt;
    }
    PortData port;
    port.if_index = index;
    port.name = name->bytes;
    port.link.carrier = status->integer == kOperUp;
    port.link.speed_mbps = static_cast<uint32_t>(speed->number);
    if (const Value* mode = find(tables.duplex, index, ValueType::kInteger)) {
        port.link.duplex = duplexOf(mode->integer);
    }
    port.counters.rx_bytes = hc[0];
    port.counters.rx_packets = hc[1] + hc[2] + hc[3];
    port.counters.tx_bytes = hc[4];
    port.counters.tx_packets = hc[5] + hc[6] + hc[7];
    port.counters.rx_errors = in_err->number;
    port.counters.tx_errors = out_err->number;
    if (const auto neighbor = tables.neighbors.find(index); neighbor != tables.neighbors.end()) {
        port.neighbor = neighbor->second;
    }
    return port;
}

/// Reads the name, uptime and bridge address from the reply to the first request.
void readScalars(const Snapshot& snapshot, PollResult& result) {
    if (snapshot.scalars.size() != scalarOids().size()) {
        return;
    }
    const Value& name = snapshot.scalars[0].value;
    const Value& uptime = snapshot.scalars[1].value;
    const Value& bridge = snapshot.scalars[2].value;
    if (name.type == ValueType::kOctetString) {
        result.sys_name = cutUtf8(name.bytes, kMaxTextBytes);
    }
    if (uptime.type == ValueType::kTimeTicks) {
        result.uptime_ticks = uptime.number;
    }
    if (bridge.type == ValueType::kOctetString && bridge.bytes.size() == 6) {
        MacAddr mac;
        std::ranges::transform(bridge.bytes, mac.bytes.begin(),
                               [](char c) { return static_cast<uint8_t>(c); });
        result.bridge_mac = mac;
    }
}

}  // namespace

PollResult buildResult(const Snapshot& snapshot) {
    PollResult result;
    result.warnings = snapshot.warnings;
    result.uptime_at = snapshot.uptime_at;
    readScalars(snapshot, result);
    const auto& infos = columnInfos();
    const auto* const missing = std::ranges::find_if(infos, [&snapshot](const ColumnInfo& info) {
        return info.required && snapshot.rows[static_cast<size_t>(info.column)].empty();
    });
    if (missing != infos.end()) {
        result.warnings.push_back("the switch has no " + std::string(missing->name) +
                                  ", so it has no ports");
        return result;
    }
    const Tables tables(snapshot);
    for (const auto& entry : tables.types) {
        if (auto port = readPort(tables, entry.first)) {
            result.ports.push_back(std::move(*port));
        }
    }
    result.fdb_usable = !snapshot.fdb_capped && !snapshot.fdb_failed;
    if (result.fdb_usable) {
        result.fdb = fdbRows(snapshot, tables.bridge_ports, result.warnings);
    }
    return result;
}

}  // namespace marmot::snmp
