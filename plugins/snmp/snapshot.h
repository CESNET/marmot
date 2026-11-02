#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "snmp/message.h"
#include "snmp/oid.h"

namespace marmot::snmp {

/// The most rows that a walk of a poll reads.
inline constexpr size_t kMaxRows = 2048;

/// The columns that a poll walks, in the order that it walks them.
enum class Column : uint8_t {
    kIfType,            ///< IF-MIB ifType, the type of the interface.
    kIfOperStatus,      ///< IF-MIB ifOperStatus, 1 for up.
    kIfInErrors,        ///< IF-MIB ifInErrors.
    kIfOutErrors,       ///< IF-MIB ifOutErrors.
    kIfName,            ///< IF-MIB ifName.
    kHcInOctets,        ///< IF-MIB ifHCInOctets.
    kHcInUcastPkts,     ///< IF-MIB ifHCInUcastPkts.
    kHcInMulticast,     ///< IF-MIB ifHCInMulticastPkts.
    kHcInBroadcast,     ///< IF-MIB ifHCInBroadcastPkts.
    kHcOutOctets,       ///< IF-MIB ifHCOutOctets.
    kHcOutUcastPkts,    ///< IF-MIB ifHCOutUcastPkts.
    kHcOutMulticast,    ///< IF-MIB ifHCOutMulticastPkts.
    kHcOutBroadcast,    ///< IF-MIB ifHCOutBroadcastPkts.
    kIfHighSpeed,       ///< IF-MIB ifHighSpeed in Mbit/s.
    kDuplex,            ///< EtherLike-MIB dot3StatsDuplexStatus, 1 unknown, 2 half, 3 full.
    kBasePortIfIndex,   ///< BRIDGE-MIB dot1dBasePortIfIndex, the ifIndex of a bridge port.
    kFdbQBridge,        ///< Q-BRIDGE-MIB dot1qTpFdbPort, index fdbId and MAC.
    kFdbQBridgeStatus,  ///< Q-BRIDGE-MIB dot1qTpFdbStatus, the same index, 3 for learned.
    kFdbBridge,  ///< BRIDGE-MIB dot1dTpFdbPort, index MAC, read if there are no Q-BRIDGE rows.
    kFdbBridgeStatus,  ///< BRIDGE-MIB dot1dTpFdbStatus, the same index, 3 for learned.
    kLldpName,         ///< LLDP-MIB lldpRemSysName, index timeMark, port and index.
};

/// The number of columns.
inline constexpr size_t kColumnCount = 21;

/// What a poll knows about a column.
struct ColumnInfo {
    Column column;          ///< Which column.
    std::string_view oid;   ///< Its OID in dotted form.
    std::string_view name;  ///< Its name in the MIBs, for the status.
    bool required;          ///< Whether a switch without it is not compatible.
};

/// Returns the columns in the order of the poll.
const std::array<ColumnInfo, kColumnCount>& columnInfos();

/// Returns the OID of @p column.
const Oid& columnOid(Column column);

/// Returns the OIDs of the first request of a poll, sysName.0, sysUpTime.0 and
/// dot1dBaseBridgeAddress.0 in that order.
const std::vector<Oid>& scalarOids();

/// What a poll read, before it is interpreted.
struct Snapshot {
    std::vector<VarBind> scalars;  ///< The reply to scalarOids().
    TimePoint uptime_at;  ///< When the reply to scalarOids() arrived, the time of sysUpTime.
    std::array<std::vector<VarBind>, kColumnCount> rows;  ///< The rows of each column.
    bool fdb_capped = false;  ///< Whether the walk of the FDB or its status stopped at kMaxRows.
    bool fdb_failed = false;  ///< Whether the walk of the FDB or its status failed.
    std::vector<std::string> warnings;  ///< Optional columns that failed or were cut.
};

/// A port of a switch, as one poll found it.
struct PortData {
    uint32_t if_index = 0;  ///< ifIndex, the key of the other tables.
    std::string name;       ///< ifName.
    LinkState link;         ///< Link state from ifOperStatus, ifHighSpeed and the duplex.
    Counters64 counters;    ///< The HC counters and the errors, the epoch is not set.
    std::string neighbor;   ///< The LLDP name of the neighbor, empty if there is none.
};

/// A MAC address that the FDB of the switch has learned on a port.
struct FdbRow {
    MacAddr mac;            ///< The address.
    uint32_t if_index = 0;  ///< The ifIndex of the port, mapped from the bridge port.
    /// Whether the entry was learned (status 3). The others (other, self, mgmt) are static, they
    /// still tell what is behind a port but are no sighting of a device.
    bool learned = false;
};

/// What a poll of a switch tells.
struct PollResult {
    std::string sys_name;                  ///< sysName.0, empty if the switch gave none.
    std::optional<uint64_t> uptime_ticks;  ///< sysUpTime.0 in hundredths of a second.
    TimePoint uptime_at;                   ///< When the switch told its uptime.
    std::optional<MacAddr> bridge_mac;     ///< dot1dBaseBridgeAddress.0.
    std::vector<PortData> ports;           ///< The Ethernet ports with all their data.
    std::vector<FdbRow> fdb;  ///< Addresses of the FDB with a valid status, on mapped ports.
    bool fdb_usable = false;  ///< False if the FDB was cut or could not be read.
    std::vector<std::string> warnings;  ///< Compatibility problems and failed columns.
};

/// Interprets @p snapshot.
///
/// Only ports with ifType 6 (ethernetCsmacd) are reported, and only those that have a value of
/// the right type in every required column, because a missing value is never taken for zero. A
/// switch that lacks a required column altogether has no ports and a warning that names it. Of the
/// FDB only the entries with a defined status (other 1, learned 3, self 4, mgmt 5) count, joined
/// to their port by the whole index, and only the learned ones are marked so. An FDB with ports
/// but no status column gives no entries and a warning.
PollResult buildResult(const Snapshot& snapshot);

}  // namespace marmot::snmp
