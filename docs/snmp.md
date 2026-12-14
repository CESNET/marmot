# Managed switch monitoring

When several computers connect through a switch, the router sees all of them on the same Ethernet port. A cable between the switch and a computer can come loose, or a link can fall back from 1 Gbit/s to 100 Mbit/s, while the link between the switch and the router remains perfectly healthy.

The `marmot-mod-snmp` plugin extends monitoring to managed switches using SNMPv2c. Their ports appear alongside the router's own ports in **Services → Marmot → Ports** and follow the same [alert rules](alerts.md). Where the switch provides the necessary information, Marmot can also show which port each device is connected to.

## Adding a switch

1. Enable SNMPv2c on the switch and create a read-only community accessible from the router. SNMPv2c sends the community in clear text. Use a trusted management network.
2. Open **Configuration → Switches** in Marmot. If the tab is missing, check that the plugin is installed and loaded in **Overview**.
3. Add the switch's IPv4 or IPv6 address and community, then **Save & Apply**. Use a numeric address. The default agent port is UDP 161.
4. Check the SNMP module status and open **Ports** after the first poll. Allow another poll for the topology to settle on networks with several switches.

For manual setup, add a named section for each switch in `/etc/config/marmot` and run `ubus call marmot reload`. Replace the sample address and community. The section name identifies the switch and must be unique.

```uci
config snmp_target 'switch1'
    option address '192.0.2.10'
    option community '<read-only-community>'
    option interval_s '60'
```

Marmot supports SNMPv2c only. With the default settings, the next poll starts 60 seconds after the previous one finishes. For a shorter or longer interval, set `interval_s` to a value between 10 and 120 seconds. See the [UCI reference](marmot.uci.example) for all settings.

## Reading the port view

Open a switch port to inspect its current link speed, past link changes, traffic and errors. The switch reports cumulative byte and packet counts, and Marmot calculates the rates in the graphs from the difference between successive polls. If the switch also reports duplex and the name of its LLDP neighbor, these appear alongside the link details.

## How Marmot locates a device

Suppose a printer is connected to port 3 of a classroom switch. A laptop is connected to port 5. Both reach the router through port 8 of the switch.

```text
Router (LAN 1)
    |
    +-- (port 8) Classroom switch
                     |-- (port 3) Printer
                     +-- (port 5) Laptop
```

An Ethernet switch learns which MAC addresses it can reach through each port. It stores those associations in its forwarding database (FDB). The router learns both addresses on LAN 1, while the switch learns the printer's address on port 3 and the laptop's on port 5. Marmot uses the more precise location reported by the switch for as long as that information is current.

The switch can also learn addresses on port 8 from traffic arriving from the rest of the network. Listing those devices as directly attached to port 8 would be misleading. Marmot recognizes the router's MAC address there and treats port 8 as an uplink.

With several monitored switches, the bridge address of another switch serves the same purpose. It may take a second poll to identify the uplinks because each switch must first report its own address. Until then, a device may briefly appear on an upstream switch. This approach assumes a tree of switches. Rings and redundant paths can give ambiguous results.

An entry in the switch table only helps locate a device already in the [inventory](monitoring.md#how-devices-appear). Static entries can identify uplinks, but they cannot establish that an individual device is currently connected or online. LLDP neighbor names are displayed for reference and do not determine the port assignment.

## Troubleshooting

Start with **Overview** or `ubus call marmot status`. Check the switch identifier and the latest warning.

| Symptom | Likely explanation or next check |
| --- | --- |
| Switch skipped | Check the section name, numeric address, community, port and interval |
| `switch_unreachable` | Three attempts at a request went unanswered. Verify connectivity from the router, SNMP version, community and switch access restrictions |
| Poll timed out | Marmot abandons a poll after 30 seconds. This warning alone does not mark the switch unreachable |
| No ports or missing ports | Check the required IF-MIB columns below. Marmot omits incomplete data instead of displaying zero counters |
| Ports visible but devices missing | Check the inventory, bridge port mapping, FDB status and uplink detection |
| Unexpected traffic spike after a switch reboot | Check whether the switch exposes `sysUpTime` so Marmot can detect counter resets |

While a switch is unreachable, Marmot retains the last reported state of its ports. A green link indicator from that switch may therefore describe the last successful poll. Check the switch status before relying on an individual port reading. Once polling succeeds again, the unreachable alert follows the usual [resolution delay](alerts.md#when-alerts-resolve).

## Switch compatibility

The plugin was tested with a MikroTik CSS106. Available details depend on the tables the switch exposes to the configured community.

| MIB | What Marmot reads |
| --- | --- |
| IF-MIB (required) | `ifType`, `ifOperStatus`, `ifInErrors`, `ifOutErrors`, `ifName`, `ifHighSpeed` and 64-bit counters for octets and unicast, multicast and broadcast packets in both directions |
| SNMPv2-MIB | `sysName` for the switch name and `sysUpTime` for restart detection |
| EtherLike-MIB | Duplex state |
| LLDP-MIB | `lldpRemSysName` for the neighbor name |
| BRIDGE-MIB | `dot1dBaseBridgeAddress` for uplinks, `dot1dBasePortIfIndex` to map bridge ports to interfaces and the fallback FDB |
| Q-BRIDGE-MIB | VLAN-aware forwarding database |

Only Ethernet interfaces (`ifType` 6) are shown. A missing required column can prevent the whole switch from reporting ports. An individual port missing a required value is skipped.

Marmot reads `dot1qTpFdbPort` and falls back to `dot1dTpFdbPort` if the first table has no rows. Device placement requires the corresponding `dot1qTpFdbStatus` or `dot1dTpFdbStatus` value to be learned (3). A missing status column, failed walk or table exceeding 2,048 entries prevents placement for that poll. A MAC address learned on several non-uplink ports also remains unassigned.

[Back to Marmot](../README.md)
