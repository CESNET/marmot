# Alerts

A link that falls back from 1 Gbit/s to 100 Mbit/s can go unnoticed for days. The network still works, and the first hint of a problem may be a backup that takes much longer than usual. Marmot watches for changes like this and records when they happen, even if nobody has the dashboard open.

In LuCI, **Services → Marmot → Overview** shows current problems and recent activity. **Alerts** keeps the history, including what happened, which device or port was involved and how the problem ended. Marmot also writes alerts and resolutions to the system log. For a message when something needs attention, set up [external notifications](notifications.md).

## When alerts resolve

A disconnected cable is an ongoing condition. It has a beginning and, usually, an end. The arrival of a new device is a one-off event. There is no corresponding recovery when that device leaves. This distinction explains why some alerts remain open on the dashboard while others go straight into the history.

The timelines below show when Marmot sends messages with the default settings. The upper line in each example represents what Marmot observes. The shaded area shows how long those observations belong to the same alert.

<img src="images/alert-lifecycle.png" width="760" alt="Marmot waits 15 minutes each way for sustained problems, delays link recovery by five minutes and groups repeated events for one hour">

### Sustained load

A short burst of CPU activity is perfectly normal when installing packages. By default, CPU load must stay at or above 95% for 15 minutes before Marmot raises an alert. Once the alert opens, the load must stay below 95% for another 15 minutes before it resolves. A brief dip during a long period of high load therefore produces no extra messages.

The same timing applies to other measured problems, including WAN saturation and port errors. The general setting is `hold_min`. Individual rules can override it. A long gap in measurements restarts the timer because Marmot cannot tell whether the problem persisted during the gap.

### Link failures and other outages

A cable coming loose interrupts traffic immediately, so Marmot reports the loss of the link as soon as it happens. A loose connector can then cause the link to go up and down several times. To avoid a succession of recovery and failure messages, Marmot waits for the link to stay up for five minutes before resolving the alert.

This delay is called the flap window (`flap_window_min`). If the link goes down again during the window, the same alert stays open. Other conditions, such as a watched device going offline, use the same delay after recovery.

### One-off events

A new device, a move to another wired port or a detected scan is recorded once. If the same event repeats within an hour of its first occurrence, Marmot increases the count on the existing alert. There is no recovery message.

### What happens after a restart

Marmot restores saved open alerts without sending the opening messages again. If monitoring can no longer continue, for example because a plugin was removed or a rule was disabled, Marmot closes the alert as **no longer monitored**. In that case the last state is unknown. Marmot reports a recovery only when it has observed that the problem is gone.

## Ignore, disregard or mute

Suppose a desktop computer has been permanently moved to another room. Its old switch port is now down, exactly as expected. Ignoring every future failure on that port would be inconvenient if a printer were connected there next week. **Disregard** lets Marmot accept this particular change and still report a later failure.

| Action | Example | Effect |
| --- | --- | --- |
| Ignore | A known device deliberately uses a static address | Suppresses matching alerts by type, subject or both |
| Disregard | A computer has been deliberately disconnected | Closes this port alert and accepts the current state |
| [Mute](notifications.md#muting-notifications) | A switch is being replaced during planned maintenance | Pauses external delivery while detection and logging continue |

An ignore rule can match an alert type, a particular device or port, or both. For example, a printer with a static IPv4 address may legitimately have no DHCP lease. Ignoring `ip_without_lease` for that printer leaves the check active for other devices. Changes take effect when the condition is next reported, so removing an ignore rule can bring an ongoing problem back.

Only open `port_down` and `speed_changed` alerts can be disregarded. For a disconnected port, the link must come back up and fail again before a new alert opens.

For a speed change, Marmot normally expects the first valid speed it observed. If a gigabit computer is replaced with a 100 Mbit/s printer, disregarding the alert makes 100 Mbit/s the expected speed. Connecting a gigabit computer again would then count as a new change and open a new alert. If the link is down when the alert is disregarded, the next valid speed becomes the expected one.

In LuCI, select **Disregard** on the alert. From the shell, find an open alert marked `disregardable` and use its numeric ID in place of `42`.

```sh
ubus call marmot alerts
ubus call marmot alert_disregard '{"id":42}'
```

Disregarding an alert takes effect immediately. Marmot saves this decision with the next important [snapshot](monitoring.md#history-and-storage). A crash before that write can bring the alert back.

## Configuring useful alerts

Most rules work with the default settings. A few depend on information that the router cannot reliably infer, such as the speed of an internet subscription or which devices should always be available.

### WAN and device traffic

A modem may negotiate a gigabit Ethernet link with the router even though the subscription provides only 100 Mbit/s downstream and 20 Mbit/s upstream. Enter the subscription speeds in **Configuration → General**. With the default 95% threshold, a nightly cloud backup using at least 19 Mbit/s of upload for 15 minutes would trigger a saturation alert. Leaving a direction blank disables the check for that direction.

For individual devices, set download and upload thresholds on the device page. Each direction has its own alert, and a value set for one device overrides the corresponding global threshold. These rates include all [routed traffic](monitoring.md#why-traffic-totals-differ), including transfers between local networks. Severity defaults to `warning` and stays fixed for the lifetime of an alert.

### Devices joining and leaving

To monitor the availability of a NAS or printer, enable **Watch this device** on its page. The [presence checks](monitoring.md#watching-and-managing-devices) give a quiet device a chance to respond before it is reported offline.

New-device alerts are off by default. To receive them, open **Configuration → Advanced → Inventory rules**. A randomized MAC address can create a separate inventory entry without another notification if its DHCP client identifier or hostname matches an older device.

### UCI example

For example, these sections in `/etc/config/marmot` enable new-device alerts and monitor a 100/20 Mbit/s WAN. Merge the options into any existing sections of the same name and run `ubus call marmot reload`.

```uci
config module 'inventory_rules'
    option new_device_enabled '1'

config module 'load_rules'
    option wan_download_mbps '100'
    option wan_upload_mbps '20'
```

On a network without DHCP, every active IPv4 device can trigger the lease rule. To disable it, set `ip_without_lease_enabled` to `0` in `inventory_rules`. On networks with DHCP, the rule waits for a usable clock to check lease expiry. IPv6 addresses are exempt because devices commonly configure them automatically.

## Rules and defaults

The following table lists the alert identifiers used in ignore rules and webhooks, along with the default criteria for opening each alert. The [UCI reference](marmot.uci.example) lists the settings and valid ranges. Rules use the core unless a plugin is indicated.

| Alert type | Trigger | Default timing |
| --- | --- | --- |
| `new_device` | First observation of a device | Off by default. When enabled, waits about a minute for DHCP information |
| `device_gone` | A watched device goes offline | After 10 minutes without observations |
| `ip_without_lease` | An online device uses an IPv4 address without a valid lease | 30 minutes |
| `new_open_port` | [Flows](flows.md) observes a previously unseen TCP service on a device | After a 24-hour learning period starting with its first observed open port |
| `port_down` | A linked Ethernet port loses carrier | Immediately |
| `speed_changed` | A port negotiates a speed different from its expected speed | Immediately |
| `error_rate` | Errors affect at least 1% of packets, with at least 10 errors per minute | 15 minutes |
| `wan_down` | The selected WAN goes down or loses carrier | Immediately, subject to the startup grace period |
| `device_moved` | A device appears on a different wired port | Immediately |
| `switch_unreachable` | A [managed switch](snmp.md) fails to respond | After three unanswered attempts |
| `cpu_high` | CPU load reaches 95% | 15 minutes |
| `ram_high` | Memory use reaches 90% | 15 minutes |
| `temperature_high` | A sensor reaches 95 °C | 15 minutes |
| `storage_low` | Free flash falls below 5% | 15 minutes |
| `wan_saturated` | Upload or download reaches 95% of the configured WAN speed | 15 minutes, requires a speed |
| `device_traffic` | A device reaches a configured upload or download rate | 15 minutes, requires a threshold |
| `wifi_channel_overloaded` | A Wi-Fi channel is busy at least 90% of the time | 15 minutes |
| `scan` | [Flows](flows.md#scan-alerts) sees repeated failed TCP connections to different hosts or ports | Within a five-minute window |
| `ioc_hit` | [Flows](flows.md#ip-blocklists) observes contact with a listed address | On flow export, requires a configured list |

Port rules also cover switches monitored by SNMP. During the first three minutes after startup, Marmot gives the WAN time to come up. If it comes up and then fails, the rule reports the failure immediately.

[Back to Marmot](../README.md)
