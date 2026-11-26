# Marmot

Marmot is a set of OpenWrt packages for simple network monitoring on off-the-shelf OpenWrt routers.
It targets home and small business environments with limited network equipment consisting of a handful of devices (or even just one).
The core of the system can be run even on devices with 16 MB of flash storage, yet Marmot scales even to gigabit networks.

## Brief overview

The core, `marmotd`, is a single C++23 process on OpenWrt's uloop and ubus.
Optional features come as plugins with their own dependencies:
- flow analysis from [ipfixprobe](https://github.com/CESNET/ipfixprobe) (`marmot-mod-flows`)
- SNMP for managed switches (`marmot-mod-snmp`)
- e-mail notifications (`marmot-mod-email`)

The OpenWrt packages are built from this repository by [feed-the-marmots](https://github.com/CESNET/feed-the-marmots).

## Configuration

marmotd works without configuration: every option has a default in the code, so
`/etc/config/marmot` holds only what differs from it. All options are described in
[docs/marmot.uci.example](docs/marmot.uci.example). Credentials are options of the
section that uses them. The file is root-only (mode 0600) because it holds credentials.

## Alerts

The analyzers raise an alert when something needs attention. A problem that lasts (CPU load, a link
that is down) is one alert that is sent when it opens and when it closes, a one-off event (a new
device) is sent once, and a repeat of it inside an hour only counts. Measured problems (CPU, memory,
temperature, storage, WAN and device traffic, port errors, Wi-Fi channel) have to last `hold_min`
minutes (15 by default) before they alert and be gone as long before they clear. The other
conditions (WAN or port down, speed change, offline device, switch, DHCP lease) clear only after
the problem has been gone for `flap_window_min` minutes (5 by default), so a short flap sends no
messages. Each rule
can be turned off and tuned in the section of its module, see
[docs/marmot.uci.example](docs/marmot.uci.example). The state survives a restart: an alert that is
still open stays open and is not sent again. A condition that holds is reported again on every
sample or every minute, so an ignore rule that is added or deleted applies at the next report. The
count of a condition grows only when it returns inside the flap window.

The closing message says how the alert closed: it recovered, an ignore rule closed it, the
operator disregarded it, or it is no longer monitored (its device or port is gone, or its rule or
module was turned off) and its last state is unknown. The same holds for the alerts that came from
data of a source module that does not run (`links`, `snmp`, `dhcp`, `system`, `traffic` or
`wifi` off, failed to start or not installed): a rule never decides on such data. Every closing
is sent, except that of a saved alert that an ignore rule already matches when the daemon
starts. The alert list shows the same reason.

An open `port_down` or `speed_changed` alert can be disregarded, with the button in LuCI or `ubus
call marmot alert_disregard '{"id":<id>}'` (the `id` comes from `alerts`, which marks such alerts
with `disregardable`). It closes the alert now and accepts the state of the port: a disregarded
`port_down` stays quiet until the link has come back and goes down again, and a disregarded
`speed_changed` makes the current speed of the port its expected one, so a later change, also back
to the former speed, alerts again. If the link is down at that moment, the next valid speed
becomes the expected one. The call fails with `not found` for an unknown
alert and with `invalid argument` for one that is not open or cannot be disregarded.

A disregard is kept in memory and saved with the next important snapshot, with the default
settings about 15 minutes later (the interval is configurable, the housekeeping adds some delay and
a write can fail). A snapshot writes `inventory.jsonl` and then `alerts.jsonl`, two separate writes.
A crash before successful persistence can lose the disregard or cause an alert to appear again
after restart. Normal shutdown attempts to flush state. After a restart the expected speed of a
port is the one of its open alert, else its newest valid speed in the saved link log. So if an
ignore rule hides a deviation during a restart, the current speed becomes the expected one and
deleting the rule afterwards does not reopen the alert. A disregard while the link is down followed
by a restart before the next valid report leaves the newest saved valid speed, the deviating one,
as the expected speed, so a different speed alerts then.
- `inventory_rules`: new device (off by default, turn it on with `new_device_enabled` or in
  Configuration → Advanced, "Inventory rules"), watched device gone, IP address without a DHCP
  lease, new open TCP port.
- `link_rules`: port down, link speed changed (a condition: the speed differs from the expected
  one of the port, which is its first valid speed, and the alert ends when the expected speed
  returns), error rate on a port, WAN down, device moved to another port.
- `resource_rules`: high CPU load, high memory use, high temperature, low flash space.
- `load_rules`: WAN saturated, a device with a high traffic rate, overloaded Wi-Fi channel.
- the module `flows` (see below): a device that scans ports or hosts, contact of a device with an
  address on an IP blocklist.
- the module `snmp` (see below): a managed switch that does not answer (`switch_unreachable`).

Time: a router has no real-time clock, so its wall time may be wrong for a while after the boot.
The measurements and the holds of the rules run on monotonic time from the start of the daemon:
`cpu_high`, `ram_high`, `temperature_high`, `storage_low`, `wan_saturated`, `device_traffic`,
`wifi_channel_overloaded` and `error_rate` hold their levels, `device_gone` waits for the offline
time of the Inventory, `new_device` waits for the lease and `new_open_port` for the learning time,
and `port_down`, `wan_down`, `speed_changed` and `device_moved` react to events, so none of them
waits for the wall time. Only decisions that use absolute timestamps wait until the wall time is
usable: `ip_without_lease` (a DHCP lease expires at a wall time, so its grace time starts then)
and the ageing of the history that was restored at the start (done by the core, not by a rule).

Limitations:
- On a network without DHCP every device raises `ip_without_lease`, disable the rule there
  (`ip_without_lease_enabled '0'` in the section `inventory_rules`).
- The load of the WAN is the rate of the network device of the interface `wan_interface` (`wan` by
  default) as netifd reports it, such as `eth1` or `pppoe-wan`. Only that one interface is
  measured: a second WAN, or a `wan6` on a device of its own, is ignored.
- `wan_saturated` needs the speed of the WAN in `wan_download_mbps` and `wan_upload_mbps` of the
  section `load_rules`, without them it never alerts.
- `device_traffic` has a threshold in Mbit/s for the download and the upload each, set globally in
  the section `load_rules`, without any it does nothing. A device can have its own thresholds in
  the LuCI device detail, which replace the global ones one by one. A device has one alert for
  each direction. Its severity is the `device_traffic_severity` of the section (default
  `warning`) or the one set for the device, and it is fixed when the alert opens, so a changed
  setting applies to the next alert. The rate of a device is all the traffic that is routed for it
  (from conntrack), not only the part that goes through the WAN. An ignore rule for the alert type
  and the device silences it.
- The load of a Wi-Fi channel needs the survey data of `rpcd-mod-iwinfo`.
- A new device that is first seen in the last minute before a restart still gets its alert when
  the daemon stops, and it is saved and logged. The external channels may not deliver it, because
  the process exits.

## Notifications

Every alert and every resolution is written to the system log. Channels send them to an external
service as well, each with its least serious alert. A channel with `detail_level` `minimal` sends no
addresses, host names or details, only the type, the severity and a device by the name you gave
it, for chat services that must not get the data of people:
- `discord`, `slack`, `mattermost`: a webhook of the chat service, with the same layout (title,
  text, fields, a colour for the severity). A Mattermost URL may use plain `http://`.
- `webhook`: the JSON below as a POST to any receiver, such as a Home Assistant webhook trigger,
  Node-RED or n8n. The URL may use plain `http://` for a receiver in the local network, the
  message then crosses the network unencrypted.
- `email`: a message to up to ten addresses through an SMTP server, see below.

```json
{
  "schema": "marmot-alert/1",
  "status": "firing",
  "type": "new_device",
  "title": "New device",
  "summary": "New device 192.168.1.23 (android-1234)",
  "severity": "info",
  "subject": "android-1234 (00:11:22:33:44:55)",
  "details": {"ip": "192.168.1.23", "interface": "br-lan"},
  "router": "router1",
  "time": "2027-01-15T08:00:00Z"
}
```

`schema` changes when a key changes its meaning or goes away. `status` is `firing`, `resolved` or
`test`. `severity` is `info`, `warning` or `critical`. `subject` is empty when the alert is about
the whole router, `details` holds keys that depend on the alert type, and `time` is missing while
the wall time of the router is not usable yet.

The channel type `email` comes with the package `marmot-mod-email`, which sends each message with
the helper `/usr/libexec/marmot-smtp`. LuCI offers the type once marmotd has loaded the plugin. A
channel has these options (see [docs/marmot.uci.example](docs/marmot.uci.example)):
- `server`: the host name of the SMTP server. It cannot be an address, because the certificate of
  the server is matched by name.
- `security`: `starttls` (the default, port 587) or `tls` (TLS from the start, port 465). A plain
  connection is not supported, so use a webhook to deliver in a local network without encryption.
- `port`: optional, 1 to 65535, by default the port of the security.
- `username` and `password`: required, the login is always PLAIN (the server must offer it after
  TLS).
- `from`: the address of the sender, and `to`: a list of 1 to 10 recipients.

The certificate must be valid for the name of the server and come from the CA certificates of the
router (`ca-bundle`), otherwise nothing is sent, and the password never goes out before that. A
message is plain text in UTF-8 with the title of the alert as the subject. It has no `Date` header
until the clock of the router is set, and the submission server may add one. A message that
cannot be delivered because of a failure that may pass is tried again as for the webhooks. A
connection that is lost after the end of the message but before the answer of the server is tried
again too, so that an e-mail may then arrive twice. The status of a channel tells why a message
failed by the step and the code of the SMTP reply, and never by what the server said.

The channel needs a libustream-ssl backend, which the standard images have and a custom image can
leave out. Without it, or without CA certificates, a message fails with "TLS is not available,
libustream-ssl is missing" or "TLS is not available, there are no trusted CA certificates". The
package has no dependency on it.

The notifications can be muted on the Overview, for a time or until they are turned back on (`ubus
call marmot notifications_mute '{"mute":true,"minutes":60}'`, `{"mute":false}` lifts it). A mute
drops what waits to be sent and silences the channels, while the system log, the alert list and
the test messages go on. An alert that opened during the mute is not sent later, but its change
or resolution after the mute is. The mute survives a restart. Its end is wall time, compared with
the clock as it is: after a boot without a real-time clock, a mute lasts until the time sync moves
the clock past its end, and a mute set before the sync can end earlier or later than chosen.

## Setup

<!-- TODO: update installation instructions later -->

The OpenWrt packages come from the [feed-the-marmots](https://github.com/CESNET/feed-the-marmots)
feed, which also holds their dependencies (ipfixprobe, the NEMEA libraries).
Add it to `feeds.conf` (or `feeds.conf.default`) of an OpenWrt buildroot or
SDK for your target:

```
src-git marmot https://github.com/CESNET/feed-the-marmots.git
```

Then install the feed's packages and build the ones you want:

```sh
./scripts/feeds update marmot
./scripts/feeds install -a -p marmot
make menuconfig     # select marmotd, luci-app-marmot and any marmot-mod-* plugins
make -j"$(nproc)"   # builds the selected packages into bin/packages/
```

Copy the built `.apk` files to the router and install them:

```sh
apk add --allow-untrusted ./marmotd-*.apk ./luci-app-marmot-*.apk ./marmot-mod-flows-*.apk
```

`marmotd` alone (with `luci-app-marmot`) fits devices with 16 MB of flash. A plugin is enabled just
by installing its package, for example `marmot-mod-snmp` for managed switches or
`marmot-mod-email` for the e-mail channel.

`marmot-mod-flows` pulls `ipfixprobe` with its UniRec output (`ipfixprobe-output-unirec`, `libtrap`,
`libunirec`). The module creates and maintains the profile `marmot` in `/etc/config/ipfixprobe`: it
captures on the network devices of the monitored networks that are up, with the plugins `basicplus`,
`dnssd` (keeping the TXT keys of `/usr/share/marmot/dnssd-txt.conf`), `http`, `idpcontent` and `tls`,
and sends the flows to the UniRec interface `u:marmot-flows` (the profile has `timeout=-2`, so that
ipfixprobe does not wait forever for a reader). Other profiles and the cache size are left alone.
When none of the networks is up, the module sets `enabled '0'` in its profile and removes its
interfaces, until one is up again. The module sets `enabled '1'` in its profile each
time it has netdevs, so to stop the capture set `enabled '0'` in the section `module 'flows'` of
`/etc/config/marmot` and `enabled '0'` in the profile, or remove the package, which deletes the
profile. Hardware flow offloading hides most traffic from the capture, the status of the module
warns about it. Software flow offloading did not hide any in a test with OpenWrt 25.12 and the
capture on `br-lan`. From the flows Marmot learns the open TCP ports (with the SSH banner) and the
mDNS names of devices, and the `new_open_port` alert needs them. A port counts only for a
connection that the capture saw from the SYN of the client on, `basicplus` provides that. The
`ipfixprobe` of the feed does it for a SYN with ECN flags (common from Apple clients) too, an
unpatched one skips such a connection and its service is missed.

The counter `capture_drops` of the module, in `marmot status` and the Flows row of the LuCI
Overview, is what `ipfixprobe` reports about its capture: the packets that the kernel dropped
before `ipfixprobe` saw them, because its capture ring was full, so the flow statistics miss them.
It counts since the capture started and starts again from 0 when `ipfixprobe` restarts. It is
absent while `ipfixprobe` does not answer. On a busy router it is often above 0.

Besides that, the flows tell Marmot a few more things about each device, which the `device` call
and the device dialog of LuCI show. They are facts with counts and times, never a verdict.
- Experimental observations of the operating system, from three sources that can disagree: the
  fingerprint of the TCP SYN of the device, the HTTP user agents that it sends and the SSH banner
  of a server. Each has its labels with a count and the first and last time, and the number of
  observations that matched no label. The user agent and the TLS server name are taken only from
  a record that starts with the SYN of the client. So a connection that the capture saw from the
  middle gives neither, and a connection with several HTTP requests gives an agent only for the
  first one (ipfixprobe starts a new record without the SYN for each further request), though
  the traffic is counted.
- The models that a device announces over DNS-SD, such as an AirPlay model or a printer type.
- Statistics of the last 24 hours for up to 64 devices: the traffic that it sent and received
  inside and outside the monitored networks, and the peers and services with the most traffic. They
  are approximate, and a flow record is not one connection. LuCI also shows the hourly details of
  the last 24 hours of a device.
- The alert `scan`, described next.

These facts are about people's devices. The TLS server names that a device used (up to 32 peers
with 3 names each) are kept in memory with the statistics. An HTTP user agent and an SSH banner
are not kept as text for this: only the label that it matched and the counts are, in the saved
inventory with the models. The banner of an open SSH port is kept with the service, as before.
Administrators see all of this in the `device` reply and in LuCI.

The module also raises the alert `scan` for a device that probes many ports of one host or one
port on many hosts, within 5 minutes. A probe is a TCP connection attempt that failed, refused
with a RST or not answered, so a scan that only hits open ports is not found. Hosts inside and
outside the monitored networks are counted apart. The options `scan_ports` (default 50),
`scan_hosts_inside` (10) and `scan_hosts_outside` (30) of the section `module 'flows'` set the
number of ports or hosts, each from 2 to 1000. A device has one alert for many ports of a host and
one for many hosts inside and for many hosts outside, each for an hour. Every further finding of
the scan within that time adds to the count of the alert and moves its last time, and the details
are those of the first finding. Not every device that triggers it scans with an intent. A broken
IPv6 uplink leaves many connections to port 443 of new servers unanswered, a firewall or the
provider may block a port such as 25 or 853, peer to peer and game clients and WebRTC try peers
that are gone, and the discovery of the local network (Windows network discovery on ports 445
and 139, printer drivers on 9100 and 631, smart home hubs, apps that list the devices) is a real
scan, though a harmless one. Raise the thresholds with the options above, or ignore the scan
alerts of the device to silence it.

The module can also match the flows against IP blocklists, none are configured by default. Add a
section `blocklist` to `/etc/config/marmot` for each list, or in LuCI under Services → Marmot →
Configuration → Blocklists. The name of the section is the id of the list (letters, digits and `_`,
at most 60 bytes), `url` is required and starts with `http://` or `https://`. `enabled`, `name` (in
the alerts, the id by default), `severity` (`critical` by default) and `interval_h` (hours between
the downloads, 1 to 168, 24 by default) are optional, and `blocklist_max_entries` and
`blocklist_max_kib` of the section `module 'flows'` limit the lists together. See
`docs/marmot.uci.example`. A section with a bad option is skipped and named in the status of the
module.

```
config blocklist 'spamhaus_drop'
	option url 'https://www.spamhaus.org/drop/drop.txt'
	option name 'Spamhaus DROP'
```

A list is plain text. The first word of a line is an IPv4 or IPv6 address or prefix, and `#` and `;`
start a comment. An entry must be followed by a newline, a space or a comment. An address or prefix
that ends the file without one is not read, because a download that was cut short could have
shortened it (`192.0.2.0/24` to `192.0.2.0/2`). The router downloads a list with an HTTP GET and
takes only the status 200. Redirects are not followed, so enter the final URL, and a list over http
can be changed on the way. A list that is not valid (it has no entry and a line that is not a
comment) or does not fit `blocklist_max_kib` is refused, and the entries and the file of the last
download are kept. A download that gets no answer, a response that is detected as incomplete or a
server error (5xx) is retried after 15 minutes, doubled up to 6 hours, and a 429 waits as long as
the server says, between 1 and 24 hours. After any other answer (404, a redirect, a list that was
refused) the next try is after `interval_h`, or for a list that was too large after a reload that
leaves it more room. A list that has no successful download for 4 intervals is unloaded and the
status says so. The downloaded files are in `/var/run/marmot/blocklists`, which is in RAM, so a
restart of marmotd does not download again. They take at most `blocklist_max_kib` and a download
needs as much again while it runs. A lower `blocklist_max_kib` deletes the files that no longer fit
and unloads their lists. A list that is over `blocklist_max_entries` is cut and the status names the
entries that were left out. The status of the module shows for each list the entries, the age and
the hits.

The alert `ioc_hit` is raised, with the severity of the list, for a device that
- attempted to connect to a listed address ("client1 attempted to connect to 1.10.16.5 (TCP port
  443), which is on the blocklist Spamhaus DROP"), a TCP connection that the capture saw from the
  SYN of the client on
- sent other traffic to a listed address, UDP or another protocol, "sent traffic to"
- answered a TCP connection attempt from a listed address ("answered a TCP connection attempt from
  1.10.16.5 to port 22"), a connection that the capture saw from the SYN, answered with SYN and ACK.

A device has one alert for each list and direction for an hour, and further contacts add to the
count of the alert, once for up to 256 flow records that are processed together. Peers in private,
shared (CGNAT), loopback, link-local, multicast and reserved ranges never match, so a list such as
FireHOL level 1 does not alert about the local network. A flow is checked when ipfixprobe exports
its record, when the flow ends or after 5 minutes of a longer one. The direction is stated only when
the record proves it, so inbound UDP and a TCP connection that is older than the capture are not
seen, nor are flows offloaded to the hardware, the traffic of the router itself and the networks
that are not monitored. A list is only as good as its source, and a shared address (CDN, hosting) can be listed for another customer, so a hit is a hint and not a proof. A server may
send a list in chunks (Spamhaus sends `drop.txt` that way), and a download cut inside a chunk is not
always noticed, over http or https. The entries after the cut are then missing until the next
download, and a list cut within its opening comments looks empty. A cut entry is never read.

Follow the terms of the lists that you use. A good start is
[Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) by The Spamhaus Project,
a free list of networks used by spammers and cyber criminals, as `drop.txt` (the example above) for
IPv4 and `https://www.spamhaus.org/drop/dropv6.txt` for IPv6. Spamhaus asks not to download it more
than once a day, which is the default `interval_h`. Each list also costs a lookup for each flow
record.

`marmot-mod-snmp` polls managed switches with SNMPv2c and shows their ports next to those of the
router. Add a section for each switch to `/etc/config/marmot`, or in LuCI under Services → Marmot →
Configuration → Switches, and apply it with `ubus call marmot reload`:

```
config snmp_target 'switch1'
	option address '192.0.2.10'
	option community 'public'
	option interval_s '60'
```

The name of the section is the id of the switch (at most 64 bytes), the address is an IPv4 or IPv6
address and not a host name, the `port` is 161 by default and `interval_s` is 60, from 10 to 120.
Only SNMPv2c is spoken, there is no SNMPv1 or SNMPv3, and the community travels in clear text, so
use a read-only community on a management network that you trust. A section with a bad address,
no community or an invalid `port` or `interval_s` is skipped and named in the status of the module.
The module reports for each Ethernet port (`ifType` 6) of a switch:
- the link (up or down, speed, duplex when the switch has the EtherLike-MIB) and the counters of
  bytes, packets and errors, and the rates in the traffic graphs of the port dialog
- the name that the LLDP table gives the neighbor of the port, only shown, it decides nothing
- the attachment of the devices that Marmot knows already, from the forwarding table (FDB) of the
  switch. SNMP only enriches devices, it never adds one.

A switch needs these columns of the IF-MIB: `ifType`, `ifOperStatus`, `ifInErrors`,
`ifOutErrors`, `ifName`, `ifHighSpeed` and the 64-bit counters of the octets and of the unicast,
multicast and broadcast packets in both directions. A switch without one of them gets a warning in
the status and no ports, and a port without a value in one of them is left out, never shown with
zeros. These are optional:
- `sysName` of the SNMPv2-MIB gives the switch its name, and `sysUpTime` lets Marmot find the
  restarts of the switch (without it the counters of a restarted switch are compared with the old
  ones).
- `dot1dBaseBridgeAddress` of the BRIDGE-MIB lets the other switches tell the uplink towards this
  one (see below).
- The EtherLike-MIB duplex, the `dot1dBasePortIfIndex` table, the FDB and the LLDP-MIB
  `lldpRemSysName` give the duplex, the mapping of bridge ports to interfaces, the attachments and
  the neighbors.

The FDB is read from the Q-BRIDGE-MIB (`dot1qTpFdbPort`) and, when that has no rows, from the
BRIDGE-MIB (`dot1dTpFdbPort`), at most 2048 entries, and its bridge ports are mapped to interfaces
with `dot1dBasePortIfIndex`. Only the entries with the status learned (3) in `dot1qTpFdbStatus` or
`dot1dTpFdbStatus` attach a device. A table with ports but no status column gives a note and no
attachments, and so does a table, or a status walk, with more entries or one that fails. An
address that the switch lists on several ports that are no uplink is not attached in that poll.

A port that carries the MAC address of the router (of a monitored network) or the bridge address of
another polled switch is an uplink, also by a static entry (self, mgmt or other), and no device is
attached to it. Static entries attach nothing and do not refresh a device. Until the other switch
had its first poll that worked the uplink towards it cannot be told, so the first poll may attach
the devices behind it to that port, and the next poll corrects it. So a tree of switches is told
apart, a ring with several paths is not.

A poll starts `interval_s` after the end of the previous one, and is dropped after 30 seconds
(a warning in the status, the switch is not unreachable). A switch that does not answer three
tries of a request raises the alert `switch_unreachable` until a poll works again. The ports keep
their last state meanwhile. Restarts are found from `sysUpTime`: the counters of a restarted switch
are not compared with the old ones, so it gives no false error rate or traffic peak.

`marmotd` cannot be installed together with `nlbwmon` (or `luci-app-nlbwmon`, which pulls it in):
nlbwmon resets the conntrack byte counters that Marmot's per-device traffic is computed from. Remove
it with `apk del luci-app-nlbwmon nlbwmon` first. Marmot shows the traffic of each device in its
Devices view and the top talkers on its Overview.

Nothing has to be set up: every alert is written to the system log (`logread`) from the start. To
get the alerts to Discord, Slack, Mattermost or another receiver as well, add a channel in LuCI
under Services → Marmot → Configuration: choose the type, paste the webhook URL, save and apply,
then press "Send test". HTTPS needs a libustream-ssl variant (the default images have
libustream-mbedtls, a missing one is reported in the status of the channel) and the CA
certificates (`ca-bundle`, a dependency of the package).

### Access for other users

`luci-app-marmot` defines two ACL groups for logins other than root:
- `luci-app-marmot`: the dashboard, that is the Overview, Alerts, Devices and Ports tabs. Read
  access shows them, write access also allows actions such as renaming a device, ignoring an alert
  or muting the notifications. It never shows credentials.
- `luci-app-marmot-config`: the Configuration tab, which reads and writes `/etc/config/marmot`,
  credentials included (webhook URLs, SNMP communities, e-mail passwords), and sends the test
  messages.

The same groups apply to the ubus API over HTTP (`/ubus` of uhttpd): an integration that logs in
with `session.login` gets the methods of the groups of its login and nothing else.

To give someone a login, install `luci-app-acl` (System → Software) and open System → ACL
Settings:
1. Press "Add" and choose a login name.
2. As "Password variant" choose "Use encrypted password hash" and type the password. The other
   variant takes the password of a system account in `/etc/shadow`.
3. Leave "Access level" at "individual". A table of all ACL groups opens, each "denied",
   "readonly" or "full". The dialog keeps `luci-base`, `luci-mod-status-index` and
   `unauthenticated` at readonly, which every login needs.
4. Set the Marmot groups for the role:

   | Role | `luci-app-marmot` | `luci-app-marmot-config` | `luci-base` |
   |---|---|---|---|
   | Looks at the dashboard (a teacher, a manager, an integration) | readonly | denied | readonly |
   | Looks after the devices and alerts | full | denied | readonly |
   | Configures Marmot | full | full | full |

   Configuring needs `luci-base` at full, because the UCI calls that save a configuration belong
   to it, for every LuCI page. Without it, Save & Apply fails with "Access denied".
5. Leave every other group at denied. A login that must not see credentials must not get
   `luci-mod-system-flash` even at readonly: the configuration backup that it downloads contains
   `/etc/config/marmot`. At full, several groups give the login root and so every credential:
   `luci-mod-system-config` (the root password), `luci-mod-system-ssh` (SSH keys),
   `luci-mod-system-cron`, `luci-mod-system-mounts`, `luci-mod-system-init`,
   `luci-mod-system-flash` and `luci-app-package-manager`.
6. Press "Save", then "Save & Apply".

The login sees Services → Marmot with the tabs of its groups. A dashboard login with read access
sees every view, with the buttons that change something disabled.

### Running Marmotd locally

Running the daemon on host machine (outside of OpenWrt) is cumbersome due to OpenWrt's
dependencies that have to be installed too (libubox, ubus and uci).
It is, however, possible, and actually necessary for the development.
See [CONTRIBUTING.md](CONTRIBUTING.md) document for all the details.

## License

Marmot is distributed under the BSD 3-Clause License, see [LICENSE](LICENSE), unless stated
otherwise. The exceptions are the patches in
[scripts/host-patches](scripts/host-patches/README.md).
