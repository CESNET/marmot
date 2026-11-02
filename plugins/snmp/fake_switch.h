#pragma once

// The MIB of a managed switch for the tests, to be served by a TestAgent.

#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "core/address.h"
#include "snmp/test_agent.h"

namespace marmot::snmp::fake {

/// A port of a FakeSwitch.
struct FakePort {
    uint32_t if_index = 1;       ///< ifIndex, also the number of the bridge port.
    std::string name;            ///< ifName.
    bool up = true;              ///< ifOperStatus.
    uint32_t speed_mbps = 1000;  ///< ifHighSpeed.
    uint64_t rx_bytes = 0;       ///< ifHCInOctets.
    uint64_t tx_bytes = 0;       ///< ifHCOutOctets.
    uint64_t rx_packets = 0;     ///< The unicast packets in, ifHCInUcastPkts.
    uint64_t tx_packets = 0;     ///< The unicast packets out, ifHCOutUcastPkts.
    uint32_t rx_errors = 0;      ///< ifInErrors.
    uint32_t tx_errors = 0;      ///< ifOutErrors.
    std::string neighbor;        ///< lldpRemSysName, none if empty.
    bool counters = true;        ///< Whether it has the HC counters, else it is not reported.
};

/// A switch as the tests describe it.
struct FakeSwitch {
    std::string sys_name = "switch";  ///< sysName.0.
    uint32_t uptime_ticks = 100000;   ///< sysUpTime.0.
    MacAddr bridge_mac;               ///< dot1dBaseBridgeAddress.0.
    std::vector<FakePort> ports;      ///< The Ethernet ports.
    /// The learned addresses with the bridge port (equal to the ifIndex) they are on.
    std::vector<std::pair<MacAddr, uint32_t>> fdb;
    /// The addresses of fdb that have the status invalid (2) instead of learned (3).
    std::vector<MacAddr> invalid;
    /// The status of the addresses of fdb that have another one than learned (3).
    std::map<MacAddr, int32_t> status;
    /// The addresses of the second FDB (id 2) of a Q-BRIDGE switch, with their bridge ports.
    std::vector<std::pair<MacAddr, uint32_t>> fdb2;
    bool fdb_status = true;  ///< Whether the FDB has the status column.
    bool qbridge = true;     ///< Whether the FDB is the Q-BRIDGE one, else the BRIDGE-MIB one.
    bool lldp = true;        ///< Whether the switch has the LLDP-MIB.
};

/// Returns a switch with the ports named Gi1 to Gi@p count, the ifIndex 1 to @p count.
FakeSwitch makeSwitch(uint32_t count);

/// Replaces the MIB of @p agent by the one of @p description.
void serve(TestAgent& agent, const FakeSwitch& description);

}  // namespace marmot::snmp::fake
