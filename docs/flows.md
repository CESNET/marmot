# Flow monitoring

The [traffic graphs](monitoring.md#why-traffic-totals-differ) in Marmot's core might show that a computer downloaded several gigabytes overnight. The next question is usually where the data came from. Did most of it come from a single server? Was that server on the local network or somewhere on the internet?

The `marmot-mod-flows` plugin adds this detail by observing packets as they pass through the router. It uses [ipfixprobe](https://github.com/CESNET/ipfixprobe) to group related packets into flows. For example, a connection from a laptop to a web server produces a record with the addresses and ports of both endpoints and the amount of data transferred in each direction. Marmot uses these records to identify the busiest peers and services, learn about devices and detect patterns such as repeated failed connections.

Flow monitoring requires more CPU time and memory than reading the router's existing counters. The [performance guide](performance.md) gives examples of what to expect on different routers.

## Getting started

Follow the [installation instructions](../README.md#installation) to install the plugin and the feed's build of ipfixprobe with its UniRec output. Marmot sets up capture automatically on the networks selected under **Configuration → General**, usually on the `br-lan` bridge.

Open **Services → Marmot → Overview** and check the **Flows** module. After a device has exchanged traffic, open its page under **Devices**. A short connection normally appears once it ends. For a long transfer, it can take up to five minutes for ipfixprobe to export the first record. Further records can belong to the same connection.

### What the router can see

Marmot associates routed traffic with devices using addresses already in the [inventory](monitoring.md#how-devices-appear). A flow alone cannot create a device. If a laptop and a NAS communicate through an external switch, the switch may forward an entire file transfer directly between them. The router then has no packets to observe.

Hardware flow offloading can also take packets out of view. If the graph shows only a small fraction of a known transfer, check the [offloading settings](performance.md#offloading-and-accuracy) before changing the capture configuration.

## What a device page shows

The information on a device page accumulates as the device communicates. A laptop may reveal which web services it uses within minutes, while a printer may remain quiet until the first print job of the day.

| Observation | How to interpret it |
| --- | --- |
| Open TCP ports | Marmot saw a client start a connection and the device respond as a server. A service can remain invisible until someone uses it |
| Names and models | Devices can advertise hostnames and model information over mDNS and DNS-SD |
| Operating system | Experimental observations from TCP connection setup, HTTP user agents and SSH server banners. The sources can disagree |
| Peers | Remote addresses ranked by traffic, sometimes accompanied by TLS server names |
| Services | Services the device used as a client, ranked by traffic |

### When an open port is new to Marmot

Marmot learns about a TCP service by observing a client initiate a connection and the server answer. Seeing only the middle of an existing transfer makes it difficult to tell which end is the server. Waiting for the start of a connection avoids mistaking a temporary client port for a listening service.

The first open port observed on a device starts a 24-hour learning period by default. During that time Marmot records services without raising `new_open_port` alerts. Afterward, a newly observed service can trigger an alert.

For example, a NAS may serve files every day but receive an SSH connection only during monthly maintenance. The first maintenance session after Marmot was installed can trigger an alert for port 22, even if SSH has been enabled for years. The alert establishes when Marmot first saw the service in use.

### Interpreting operating system observations

The first packets of a TCP connection can suggest a broad family of operating systems. An HTTP user agent or an SSH server banner may give a more specific name. These clues come from different layers of software, so Marmot shows them separately with observation counts and dates.

For example, the [device shown in the monitoring guide](monitoring.md#watching-and-managing-devices) has a TCP fingerprint consistent with Linux or Android, an HTTP user agent indicating Linux and an SSH banner mentioning Ubuntu. These observations are compatible. A high count for the TCP fingerprint simply means Marmot saw many connections with that pattern.

### Hourly and daily statistics

To investigate the overnight download, select the relevant hours under **Flow statistics**. Start with **Totals** to see how much the device sent and received. Then look for the largest transfers under **Peers** and check **Services** for the protocols and ports the device used as a client.

<img src="images/device-flows.png" width="700" alt="Hourly traffic graph and tables showing 3.83 GiB received from outside the monitored networks, including 2.99 GiB from one peer">

In this example, one peer accounts for about 3 GiB of the 3.83 GiB received from outside the monitored networks. A TLS server name, when available, can help identify the service behind an address. The distinction between inside and outside follows the configured network list. A server on an unmonitored local VLAN also counts as outside.

The router has limited memory, so Marmot keeps hourly totals for the last 24 hours and a shorter list of the busiest peers and services in each hour. The totals cover all the traffic observed for that device. The rankings are approximate because less active peers can fall out of the list. The **Estimate** and **Error** columns indicate the uncertainty when comparing peers with similar traffic volumes.

Detailed statistics are available for up to 64 devices at a time. When the table fills up, a new device can take the place of one that has been idle for at least an hour. This limit applies only to flow statistics. The device remains in the main inventory with its ordinary traffic graph.

### Privacy and retention

Dashboard users can see communication patterns and service information. Peer statistics and associated TLS server names stay in memory and disappear on restart. The saved inventory can include models, operating system labels and counts, and SSH banners associated with open ports. Raw HTTP user agents are discarded after classification. Consider [dashboard permissions](access-control.md) and [notification detail levels](notifications.md#adding-a-channel) when sharing access.

## Scan alerts

A computer looking for a printer may try the same service on several local addresses. A device looking for available services on one server may instead contact many ports on that address. Both patterns can produce a `scan` alert.

Marmot counts failed TCP connection attempts, either refused or unanswered, over IPv4 and IPv6. The thresholds below apply within five minutes.

| Pattern | Threshold | Option in `config module 'flows'` |
| --- | --- | --- |
| Several ports on one host | 50 ports | `scan_ports` |
| One port on hosts inside monitored networks | 10 hosts | `scan_hosts_inside` |
| One port on hosts outside monitored networks | 30 hosts | `scan_hosts_outside` |

The three patterns are counted separately. Repeats of the same pattern for a device increase the alert count for an hour. The details describe the first finding.

An alert is a reason to check what the device was doing. For example, an IPv6 outage can leave connections to many unrelated web servers unanswered. If several clients suddenly trigger the same alert for port 443, check the uplink before investigating each device separately. Discovery software, peer-to-peer clients and blocked services can also explain recurring alerts.

For expected activity from one device, an [ignore rule](alerts.md#ignore-disregard-or-mute) keeps the detector active for the rest of the network. If the same pattern is common across the network, the thresholds can be adjusted in the [UCI configuration](marmot.uci.example). The rule misses UDP scans and scans in which every attempt succeeds.

## IP blocklists

An IP blocklist is a collection of addresses or network prefixes published by a list provider. Marmot compares the addresses in observed flows with the configured lists and reports matches. The traffic still passes according to the existing firewall rules.

No lists are enabled by default. In **Configuration → Blocklists**, add a list, enter its final download URL, save and apply. Check the module status for the entry count, age and hits.

For example, to use [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) for IPv4, add this section to `/etc/config/marmot` and run `ubus call marmot reload`.

```uci
config blocklist 'spamhaus_drop'
    option url 'https://www.spamhaus.org/drop/drop.txt'
    option name 'Spamhaus DROP'
```

Use a separate section for each additional list, including IPv6 lists. Follow the provider's usage terms and refresh limits. Marmot defaults to daily updates and `critical` severity. Prefer HTTPS. The downloader expects a successful response directly from the configured URL and does not follow redirects.

### Interpreting a match

An `ioc_hit` alert describes what Marmot observed. A device may have attempted a TCP connection to a listed address, sent other traffic to it or answered an incoming TCP connection attempt. An attempt can fail. A listed address can also host several unrelated customers. Check the device, direction and service before deciding what action to take.

Private, shared, loopback, link-local, multicast and reserved ranges are excluded. Inbound UDP and TCP connections already established before capture began lack sufficient evidence of direction. Visibility also depends on the selected networks and offloading. Matches are evaluated on export and grouped by device, list and direction for an hour.

### List format and limits

Use plain text with one IPv4 or IPv6 address or prefix as the first word on each line. A hash or semicolon begins a comment. End the last entry with a newline, whitespace or a comment so a truncated address cannot be mistaken for a complete entry.

Two limits apply across all lists. By default, Marmot can load 16,384 entries and store 2 MiB of downloaded files in `/var/run/marmot/blocklists`. If a list contains too many entries, Marmot omits the excess and reports the count in its status. If the download exceeds the file size limit, Marmot rejects the update.

The files occupy RAM, and downloading a replacement can temporarily require as much space again. On small routers, keep the default limits. Loading very large lists can briefly delay other work in the daemon.

Temporary failures are retried. Marmot keeps the previous list when an update fails, then unloads it after four refresh intervals without success. A truncated download can sometimes appear valid. If coverage changes unexpectedly, check the entry count and last successful refresh.

## Managing the capture

Marmot maintains the `marmot` profile in `/etc/config/ipfixprobe`. When a monitored network comes up, Marmot adds its underlying device to the capture. If all monitored networks go down, capture pauses. Make changes to the network selection in Marmot, since it can overwrite manual edits to the managed profile.

Other profiles remain independent. For instance, a second profile can export IPFIX to an external collector, but it captures and processes the packets a second time. Allow for the extra CPU and memory use.

To stop capture while keeping the package installed, disable the `flows` module in Marmot and apply the change first. Then disable the `marmot` profile in ipfixprobe. Otherwise Marmot can re-enable the profile when a network comes up. Removing the plugin also removes its managed profile.

## Troubleshooting

Open **Overview → Flows** or run `ubus call marmot status`. Compare two readings while the network is busy.

| Symptom | What to check |
| --- | --- |
| No records | Verify the monitored networks are up, the module is enabled and ipfixprobe has the UniRec output installed |
| Traffic totals are unexpectedly low | Disable hardware flow offloading. It can hide packets even when the capture reports zero drops |
| `capture_drops` increases | The kernel discarded packets before ipfixprobe could read them. This counter resets when capture restarts and can be absent while ipfixprobe is unavailable |
| `dropped` increases | Flow records were lost between the reader and Marmot's processing queue |
| Some devices lack statistics | Check which device owns the IP address in the inventory. A rising `stats_untracked` count can indicate that all 64 places are occupied |
| Missing scan observations | Check `scan_untracked` for attempts the detector could not track |

If loss rises under load, check [hardware capacity, software offloading and packet steering](performance.md). The router can keep forwarding packets even when statistics are incomplete.

[Back to Marmot](../README.md)
