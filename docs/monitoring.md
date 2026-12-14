# Monitoring devices and networks

Which devices are connected to the network? On a home router, the list of DHCP leases is often a good place to start. It can still contain a phone that left the house hours ago, though, while a printer with a manually assigned address may never appear there. The list of associated Wi-Fi clients tells a different part of the story and leaves out wired devices altogether.

Marmot combines these sources with information from the router's network and bridge tables to build a single device inventory. Each device has a history, so it is possible to see when it was last online, which addresses it used and where it connected to the network.

In LuCI, open **Services → Marmot → Overview** for current problems, top talkers and router health. From there, **Devices** leads to the inventory and **Ports** to the physical links and WAN history. All three views work with the core daemon and LuCI app, even during an internet outage.

## Choosing networks

On a typical home router, Marmot's default selection of `lan` covers both wired and wireless clients. If your router also provides a guest network or a separate VLAN for smart home devices, decide which of these networks should appear in the inventory.

In **Configuration → General**, select the logical network names from `/etc/config/network`. For example, choose `lan` for the network that uses the `br-lan` bridge. To monitor both the main and guest networks, select `lan` and `guest` together.

The equivalent section in `/etc/config/marmot` is shown below. Edit the existing section if present. An explicit network list replaces the default.

```uci
config main 'main'
    list network 'lan'
    list network 'guest'
    option wan_interface 'wan'
```

Run `ubus call marmot reload` after editing the file. Check `ubus call marmot status` for configuration warnings. If installed, [flow monitoring](flows.md) follows the selected networks automatically. Each network adds capture overhead.

The WAN selection is separate because Marmot uses it to measure the load on the internet connection. For the selected interface, usually `wan`, Marmot reads the counters of the layer 3 device reported by netifd, such as `eth1` or `pppoe-wan`. On a router with two uplinks, only the selected one contributes to the WAN graph. The same limitation applies to `wan6` if it uses a separate device.

## How devices appear

Marmot discovers devices during normal network activity. For instance, when a laptop connects over Wi-Fi and requests an address, the router learns its MAC address from the association and may learn its hostname from DHCP. The kernel's neighbor table helps match IP addresses to the laptop, while the bridge forwarding database records the port on which its MAC address was last seen.

Marmot does not scan every address on the network. A quiet device may therefore take a while to appear, especially if it only communicates with other devices on an external switch. Flow records and [managed switch data](snmp.md) can fill in details about known devices, but only the router's own tables and services add devices to the inventory.

### Why a device may appear more than once

Marmot identifies a device by its MAC address. A laptop keeps its history when DHCP assigns it a new IP address. If another device later receives its old address, the laptop's record still shows that it once used it.

A phone that changes its MAC address for privacy can therefore appear several times. Two records with the same hostname might belong to the same phone, but they might also belong to two identical devices. Merging them could hide the disappearance of a watched device while the other one remains online. Marmot keeps the records separate and uses the hostname or DHCP client identifier to suppress likely duplicates of the [new device alert](alerts.md#configuring-useful-alerts).

### Where a device is connected

After a laptop switches from Ethernet to Wi-Fi, an old entry in the bridge table may still point to the cable. Marmot gives the current Wi-Fi association priority. Similarly, when a managed switch reports a device on one of its ports, that recent observation takes precedence over the router's port leading to the switch.

## Watching and managing devices

Open a device in **Devices** to give it a recognizable name, add notes or set traffic thresholds. The example below shows the first and last sightings of a device and its current lease. The operating system observations come from the optional [flows plugin](flows.md#what-a-device-page-shows).

<img src="images/device-detail.png" width="650" alt="LuCI device page for dev8 with its online state, address lease, observation times and operating system estimates">

For equipment that should always be available, such as a NAS, enable **Watch this device**. Marmot will then check whether the device is still reachable during quiet periods and raise an alert if it goes offline.

A lease tells the router how long a device may use an address. It says little about whether the device is still there. For this reason, an unexpired lease or a stale neighbor entry alone cannot keep a device online. By default, Marmot marks a device offline after ten minutes without any sign of activity.

A NAS may easily go that long without exchanging traffic overnight. After four minutes of silence, Marmot sends a watched device a direct ARP request or IPv6 Neighbor Solicitation. A reply confirms that the device is still present. Unwatched devices receive no such probes.

### Removing old devices

Over time, the inventory can accumulate visitors' phones and equipment that has since been replaced. Marmot automatically forgets devices after 30 days of inactivity unless they have annotations such as a name, a note or a watch setting. To remove an entry manually, select **Forget** on its page. The device can appear again if the router sees it later.

The inventory also has a size limit based on available RAM. By default, it holds 500 devices on routers with 128 MB of RAM and 1,000 on routers with at least 256 MB. When it fills up, Marmot makes room by removing the least recently seen offline device without annotations. If all records are still in use or protected by annotations, new devices have to wait until space becomes available.

## Why traffic totals differ

Suppose a laptop on the guest network has permission to copy files to a NAS on `lan`. During a large transfer, both devices may appear among the top talkers even though the WAN graph remains flat. The router is forwarding traffic between two local networks, so none of those bytes cross the internet connection.

| View | What it measures |
| --- | --- |
| Device traffic and top talkers | Routed traffic attributed to local devices through conntrack, including traffic between monitored networks |
| WAN | Traffic on the selected WAN device, averaged over about a minute for saturation alerts |
| Ethernet port | Traffic crossing that physical port, potentially from several devices |
| [Flow statistics](flows.md) | Traffic observed by ipfixprobe, broken down by peer and service |

If both devices are instead on the same bridged LAN, the transfer can bypass the router's IP forwarding path altogether. It then contributes nothing to the per-device conntrack totals, even if a port counter records the traffic. For internet usage, the WAN graph is a better guide than the sum of the device rates.

Marmot reads conntrack counters once a minute and receives final counts for ended connections. `nlbwmon` resets those counters and conflicts with Marmot. Hardware flow offloading can cause both overcounting and undercounting. See [performance and accuracy](performance.md).

## Router and link health

A slow transfer can have a simple physical cause. On the **Ports** page, open the relevant port and check whether it recently negotiated a lower speed or started reporting errors. Its link history makes it possible to compare the time of the change with the start of the problem.

For wireless clients, channel use measures the fraction of time the radio senses a busy channel. Nearby networks share that airtime, so a busy channel can coincide with very little traffic from your own devices. This measurement requires survey data through `rpcd-mod-iwinfo`.

Marmot also tracks CPU load, memory use, the highest reported temperature and free flash space. A router without a temperature sensor cannot report overheating. See [alert thresholds](alerts.md) for when measurements trigger notifications.

## History and storage

After a restart, a device can still have a name and a long connection history while its traffic graph is empty. Saving every graph sample would mean frequent writes to flash. Marmot keeps those samples in memory and saves information that is difficult to reconstruct, such as names, past addresses and alerts.

| Data | Retention and restart behavior |
| --- | --- |
| Names, notes, watch settings and ignore rules | Saved immediately |
| Inventory and alert history | Restored from periodic snapshots. Live states remain unknown until observed again |
| Measurement graphs | RAM only. Ten-second averages for one hour and five-minute averages for one day. Device graphs have only five-minute averages |
| Detailed peer and service statistics | RAM only, hourly for the last 24 hours for up to 64 devices |

Graphs start empty after a daemon restart, including when installing or removing plugins. Ordinary configuration reloads preserve learned state.

Marmot normally saves the inventory and alert history every four hours. Important changes, such as discovering a device or opening an alert, shorten the interval to about 15 minutes. A clean shutdown also attempts to save the latest changes. After an unexpected power loss, the most recent successful snapshot determines how much history is available.

Many routers start with an incorrect clock. Marmot waits for time synchronization before writing snapshots so that a temporary date at boot does not become part of the saved history. After an hour without synchronization it uses the available clock.

The default directory is `/etc/marmot`. Inventory and alert snapshots have separate budgets of 5% and 2.5% of the filesystem's total size. The oldest closed alerts are removed first as the history fills. For longer histories, select a mounted storage directory in **Configuration → General** and restart Marmot. Check the [UCI reference](marmot.uci.example) for storage budgets, mount wait time and retention options.

[Back to Marmot](../README.md)
