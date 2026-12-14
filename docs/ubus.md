# Marmot ubus API

LuCI gets its device lists, traffic graphs and alert history from the same `marmot` object that is available to scripts on the router. For example, a small dashboard can show the number of online devices and open alerts with a single call. Only when someone opens a particular device does it need to fetch that device's history.

Marmot does not publish ubus events. Applications that need regular updates can poll the relevant methods. For alerts and resolutions, a [generic webhook](notifications.md#generic-webhook) can deliver messages as they occur without polling.

This guide covers API version **1**. The examples use the OpenWrt `ubus` command on the router. Start by listing the methods registered by the running daemon and checking its status.

```sh
ubus -v list marmot
ubus call marmot status
```

Marmot validates arguments in its handlers, so `ubus -v list marmot` lists the methods without their parameter definitions.

## Choosing a method

| Task | Read | Change |
| --- | --- | --- |
| Check the daemon and configuration | [status](#status) | [reload](#reload) |
| Work with the inventory | [devices](#devices), [device](#device) | [device_set](#device_set), [forget_device](#forget_device) |
| Inspect links and networks | [ports](#ports) | |
| Read graphs and flow statistics | [metrics](#metrics), [module_device](#module_device) | |
| Handle alerts | [alerts](#alerts) | [alert_disregard](#alert_disregard) |
| Manage ignore rules | [ignore_list](#ignore_list) | [ignore_add](#ignore_add), [ignore_del](#ignore_del) |
| Check notification channels | [status](#status) | [test_notification](#test_notification), [notifications_mute](#notifications_mute) |

### Calling Marmot from another application

An application on the router can use ubus directly. An external application can use the JSON-RPC endpoint at `/ubus` if uhttpd and rpcd are configured for it. After authenticating with `session.login`, send the session ID, object name, method name and argument object in that order. For example, this request asks for the number of open alerts without fetching their details.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "call",
  "params": ["<session-id>", "marmot", "alerts", {"state": "open", "limit": 0}]
}
```

A successful response with two open alerts would look like this.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": [0, {"total": 2, "offset": 0, "limit": 0, "alerts": []}]
}
```

Check for a JSON-RPC error first, then check the ubus status in `result[0]`. Zero means success. The examples below describe the payload in `result[1]`, which is also what the local command prints on success.

The [LuCI permission groups](access-control.md) apply to authenticated HTTP calls. Read access to `luci-app-marmot` grants all eight read methods. Write access adds the six methods for changing devices, alerts, ignore rules and notification muting. Testing a channel requires write access to `luci-app-marmot-config`. Neither group grants `reload`. Use an authorized local call to reload configuration. Treat session IDs as credentials and use HTTPS for remote access.

### Arguments, times and missing values

Pass arguments as a single JSON object. Use integers for counts and IDs and the format `02:00:00:00:00:01` for MAC addresses.

Marmot ignores unrecognized arguments. A misspelled optional field can therefore change the scope of a request without causing an error. For example, if an [ignore_add](#ignore_add) request contains a valid `alert_type` but misspells `subject`, the rule applies to every subject of that type. Check [ignore_list](#ignore_list) to confirm the scope.

Timestamps are Unix epoch seconds. Check `status.time.state` before relying on absolute times, especially just after boot. Missing state fields indicate an unknown value. For example, after a restart, Marmot omits `now_online` until it can determine whether a device is online. Only an explicit `false` means offline.

### Pagination

`devices`, `ports` and `alerts` accept optional nonnegative integers `offset` (default 0) and `limit` (default 50, capped at 100). Each reply contains `total`, `offset`, the effective `limit` and an array named after the method. Filtering happens before pagination. A limit of zero returns an empty page with the matching count.

```sh
ubus call marmot devices '{"offset":0,"limit":25}'
ubus call marmot devices '{"offset":25,"limit":25}'
```

Each page reflects the state at the time of the request. Entries can move between pages, so use MAC addresses or alert IDs to detect duplicates. Clients cannot specify a sort order.

## Daemon and configuration

### status

Takes no arguments. For a dashboard, start with `counters.devices_online` and `counters.open_alerts`. When a graph is empty, check the corresponding module's state and message before interpreting a missing measurement as zero.

| Field | Contents |
| --- | --- |
| `version`, `api_version` | Daemon version string and integer API version. Removing a method or field or changing its meaning changes the API version. Clients should tolerate additions |
| `rss_bytes` | Resident memory of the daemon in bytes, when available |
| `time` | `wall` and clock `state`, one of `waiting`, `synced`, `fallback` or `unusable` |
| `config` | Monitored `networks` and `wan_interface` |
| `warnings` | Array of diagnostic strings, including configuration warnings |
| `storage` | `dir`, `last_error` and `state` (`idle`, `waiting`, `ready` or `unavailable`) |
| `persistence` | Health of `user`, `inventory` and `alerts` files, write counts, failures, truncation and omitted records |
| `counters` | Inventory and alert counts, limits and dropped entries |
| `modules` | Array of reports with `name`, `enabled`, `state` (`running`, `stopped` or `error`), `message`, optional `last_data` and module-specific `counters` |
| `channel_types`, `channels` | Available notification types and an array of [channel reports](#test_notification) |
| `mute` | Present only during a [mute](#notifications_mute). An empty object means the mute is indefinite |

The inventory counters include `devices`, `devices_online`, `device_limit`, `devices_dropped`, `annotations`, `annotation_limit`, `ports`, `switches` and `interfaces`. For alerts, distinguish the retained history (`alerts`) from current problems (`open_alerts`) and cumulative activity (`alerts_opened` and `alerts_dropped`). The `ignore_rules` counter gives the number of configured rules.

Each file report under `persistence` includes `load` (`not_loaded`, `new`, `loaded` or `corrupt`), `detail`, `records_skipped` and `write_error`. If a change fails to persist, check `persistence.last_error` and `persistence.write_failures` as well as the individual file reports.

### reload

After editing [`/etc/config/marmot`](marmot.uci.example), reload the configuration without restarting the daemon.

```sh
ubus call marmot reload
```

A clean reload returns `{"ok":true,"warnings":[]}`. **Check `ok` even when the ubus call succeeded.** If it is false, Marmot rejected the new configuration and kept the previous one. If it is true, `warnings` can still name settings that were ignored. The UCI reference identifies options that require a restart.

## Devices and ports

### devices

Returns [paginated](#pagination) device summaries in MAC address order.

```sh
ubus call marmot devices '{"limit":1}'
```

```json
{
  "total": 1,
  "offset": 0,
  "limit": 1,
  "devices": [{
    "mac": "02:00:00:00:00:01",
    "name": "Office printer",
    "watched": true,
    "randomized": true,
    "first_seen": 1796102400,
    "last_seen": 1796106000,
    "now_online": true,
    "addresses": ["192.168.1.23"],
    "attached": {"switch": "", "port": "lan2"}
  }]
}
```

`randomized` reports the locally administered bit of the MAC address. A manually assigned address can also have this bit set. `ssid` appears during a Wi-Fi association. `attached` is the last known port and `addresses` can include old addresses. Use `device` to check current ownership and attachment.

### device

Requires a `mac` string and returns the device record directly, without a wrapping `device` field.

```sh
ubus call marmot device '{"mac":"02:00:00:00:00:01"}'
```

The record includes `mac`, display `name`, `watched`, `first_seen`, `last_seen`, `client_id` and, when known, `now_online`. Several fields differ from the list summary because the detail view includes history.

| Field | How to interpret it |
| --- | --- |
| `online`, `attached` | Arrays of changes with `since` and either `online` or the pair `switch` and `port` |
| `attached_now`, `attached_seen` | Current port object when known and time of the last attachment observation when available |
| `addrs`, `leases` | Address histories with `ip`, `first` and `last`. Look for `owner: true` in `addrs` to identify addresses currently assigned to this device in the inventory |
| `lease`, `wifi` | Optional current lease (`ip`, `expires`) and association (`ap_iface`, `ssid`, `signal_dbm`, `rate_kbps`) |
| `names`, `models` | Observations with `text`, `first` and `last`. Names include `source`, models include `service` and `key` |
| `services` | Observed TCP services with numeric `port`, `first`, `last` and `banner` |
| `os` | Optional `tcp`, `http` and `ssh` observations. Each has `since`, `last_observed`, `unmatched` and `labels` with `label`, `count`, `first` and `last` |
| `annotation` | User settings from [device_set](#device_set), when present. Its `name` is the custom name, which can differ from the display name |
| `modules` | An object per running module. For example, `modules.flows.stats` contains a [flow summary](#module_device) when available |

A MAC address with only a saved annotation returns just `mac` and `annotation`. An address with neither a device nor an annotation returns `Not found`.

### device_set

Provide `mac` and at least one of the fields below. Omitted fields retain their previous values.

```sh
ubus call marmot device_set '{"mac":"02:00:00:00:00:01","name":"Office printer","watched":true}'
ubus call marmot device_set '{"mac":"02:00:00:00:00:01","upload_mbps":10}'
```

| Field | Accepted value | Clear with |
| --- | --- | --- |
| `name` | UTF-8 string up to 64 bytes | `""` |
| `description` | UTF-8 string up to 128 bytes | `""` |
| `watched` | Boolean | `false` |
| `download_mbps`, `upload_mbps` | Integer from 1 to 100000 Mbit/s per direction | `0` |
| `traffic_severity` | `info`, `warning` or `critical` | `""` |

Text fields cannot contain ASCII control characters or DEL. Clearing a traffic setting restores the corresponding global setting. Clearing the last value removes the annotation. Settings can be saved before a device is first observed, but this alone does not add it to `devices`. Success returns `{"ok":true}`.

### forget_device

This removes the device's inventory record, history and annotation. Use `device_set` instead to clear a single setting. A device that is still active can be discovered again.

```sh
ubus call marmot forget_device '{"mac":"02:00:00:00:00:01"}'
```

The required `mac` can also identify an annotation alone. Forgetting a device closes open alerts about that MAC address. Success returns `{"ok":true}`. An unknown address returns `Not found`.

### ports

With no arguments, this returns a page of physical ports and two additional arrays, `switches` and `interfaces`. To look up one port, pass its `port` name and, for a managed switch, its configured `switch` ID.

```sh
ubus call marmot ports
ubus call marmot ports '{"port":"lan2"}'
ubus call marmot ports '{"switch":"switch1","port":"ether3"}'
```

An omitted or empty `switch` identifies the router. Supplying `switch` without `port` is invalid. An unknown port gives an empty `ports` array. Only `ports` is filtered and [paged](#pagination). The other arrays are returned in full even when no port matches.

| Field | Contents |
| --- | --- |
| `ports[]` | Physical ports identified by `switch` and `port`, with the time of the last observation in `last_seen` |
| `ports[].link_now` | Current `carrier`, `speed_mbps` and `duplex` (`full`, `half` or `unknown`). Omitted while the link state is unknown |
| `ports[].link[]` | History of link changes with the same fields as `link_now` and a `since` timestamp |
| `ports[].devices[]` | Online devices currently attached to the port, identified by `mac` and `name` |
| `ports[].neighbor` | LLDP neighbor name, when available |
| `ports[].counters` | `rx_bytes`, `tx_bytes`, `rx_packets`, `tx_packets`, `rx_errors` and `tx_errors`. For rates, use [metrics](#metrics) |
| `switches[]` | Managed switches with `id`, `address` and `name`. The name can be empty until the switch reports it |
| `interfaces[]` | Logical interfaces with `network`, `monitored`, `last_seen`, optional `up_now`, an `up` history with `up` and `since`, and `addrs` entries with `prefix`, `first` and `last` |

## Measurements and flow statistics

### metrics

To draw a graph, first request the available series from a running `module`. Then pass one of the returned IDs as `series` to fetch its history.

```sh
ubus call marmot metrics '{"module":"system"}'
ubus call marmot metrics '{"module":"system","series":"cpu","period":3600,"points":120}'
```

The first call returns a `series` array of objects with `id`, latest value `last` and sample timestamp `time`. A series without a sample has only an ID. The available IDs depend on the interfaces, devices and sensors present on the router.

| Module | Series IDs | Units |
| --- | --- | --- |
| `system` | `cpu`, `mem`, `load`, optional `temp` | CPU and memory use in percent, one-minute load average, temperature in °C |
| `links` | `<netdev>/rx`, `<netdev>/tx` | Bytes per second on a router port |
| `snmp` | `<switch>/<port>/rx`, `<switch>/<port>/tx` | Bytes per second on a managed switch port |
| `traffic` | `<mac>/rx`, `<mac>/tx` | Bytes per second for a device |
| `wifi` | `<phy>/busy` | Percentage of time the channel was busy |

The optional integer `period` specifies the time range in seconds (60 to 86400, default 3600). The optional integer `points` sets the requested resolution (1 to 360, default 120). An unknown or stopped module or an unknown series returns `Not found`.

A router that has only recently started collecting CPU measurements might return just a few points.

```json
{
  "id": "cpu",
  "step": 30,
  "points": [[1796106000, 5.25], [1796106030, 8.5], [1796106060, 4.75]]
}
```

Each pair contains an epoch timestamp and a value. Marmot averages samples to fit the requested resolution. `step` is the interval in seconds between successive time buckets. Empty buckets are omitted, so plot the returned timestamps and allow for gaps. The [measurement history](monitoring.md#history-and-storage) starts empty after a restart.

### module_device

An application displaying one device can use `device` for a summary and request larger datasets only when needed. Pass a running `module` and the `mac` of a device in the inventory. An annotation alone is insufficient. A missing device or stopped module returns `Not found`. A running module without a device query implementation returns an empty object.

```sh
ubus call marmot module_device '{"module":"flows","mac":"02:00:00:00:00:01"}'
```

The [flows plugin](flows.md#hourly-and-daily-statistics) supplies two related views. The summary in `device` under `modules.flows.stats` has `since`, `inside`, `outside`, `peers` and `services`. The separate `module_device` call returns `current` and `hours` directly at the top level.

`current` is the start of the current hourly interval in epoch seconds. The intervals follow the router's monotonic clock, so they need not start on the hour by wall time. The `hours` array is newest first, can be empty and can omit the current interval. Each entry has `start`, `inside`, `outside`, `peers`, `services` and `open_ports`.

- **Totals:** `inside` and `outside` group peers by the monitored networks. Each gives `records`, byte counts `sent` and `received`, and packet counts `packets_sent` and `packets_received` from the device's perspective.
- **Peers and services:** Each row includes `records`, `sent`, `received`, `estimate` and `error`. Peer rows have `ip` and either TLS server `names` in the summary or `location` (`inside` or `outside`) in hourly results. Service rows have `protocol` (`tcp` or `udp`) and numeric `port`.
- **Hourly details:** `open_ports` lists TCP port numbers observed on the device as a server. Optional `peers_min_estimate` and `services_min_estimate` give upper bounds in bytes for entries missing from a full hourly ranking.

#### Interpreting traffic estimates

Marmot keeps a limited number of peers and services per hour. If a peer enters the table partway through an hour, its `sent`, `received` and `records` counters may miss earlier traffic. For each row, `estimate = sent + received + error`.

For a **single hourly row** in `module_device`, the traffic volume in the observed flow records lies between `estimate - error` and `estimate` bytes, counting both directions. For example, an estimate of 12,000 bytes with an error of 2,000 means the peer accounted for between 10,000 and 12,000 bytes. This range cannot account for packets missed during capture.

For the **merged summary** in `device`, use the estimates only to rank peers and services. A peer can have traffic in an hour when it was absent from the table. That hour contributes nothing to its summary row, so the same bounds do not hold across hours.

## Alerts and ignore rules

### alerts

Use `state` to distinguish current problems from past activity. The default `all` includes both. `open` selects unresolved conditions. `resolved` includes closed conditions and one-off events such as a new device, even though those events have no recovery time.

```sh
ubus call marmot alerts '{"state":"open","limit":10}'
ubus call marmot alerts '{"subject":{"kind":"mac","mac":"02:00:00:00:00:01"}}'
```

The optional `subject` and `state` filters can be combined. Results are [paged](#pagination) and ordered by resolution time when available, otherwise by opening time, most recent first. Higher IDs come first on a tie. IDs are unique within the retained history. A repeated event can change `last` and `count` without moving to the front of the list.

For example, the first query above could return a single open alert after the printer on `lan2` was disconnected. The subject identifies the physical port. The rule needs no additional `key` to distinguish this alert from another on the same port.

```json
{
  "total": 1,
  "offset": 0,
  "limit": 10,
  "alerts": [{
    "id": 42,
    "alert_type": "port_down",
    "severity": "warning",
    "subject": {"kind": "port", "switch": "", "port": "lan2"},
    "key": "",
    "summary": "lan2 lost its link",
    "details": {"port": "lan2"},
    "first": 1796106060,
    "last": 1796106060,
    "count": 1,
    "open": true,
    "disregardable": true,
    "resolution_pending": false
  }]
}
```

If the link comes back up, `resolution_pending` becomes true during the recovery delay. Once the alert resolves, `open`, `disregardable` and `resolution_pending` are all false. The record then includes a `resolved` timestamp and `"closure":"recovered"`. It is still available through `state: "resolved"` or `state: "all"`.

| Fields of each alert | Meaning |
| --- | --- |
| `id`, `alert_type`, `severity` | Random numeric alert ID, [rule identifier](alerts.md#rules-and-defaults) and `info`, `warning` or `critical` |
| `subject`, `key` | Affected entity and a string distinguishing alerts of the same type and subject, such as traffic directions |
| `summary`, `details` | Human-readable message and an object of type-specific string values |
| `first`, `last`, `count` | First and most recent occurrence times and occurrence count |
| `open`, `resolution_pending` | Whether the condition is open and whether Marmot is waiting for the [recovery delay](alerts.md#when-alerts-resolve) to pass |
| `disregardable` | Whether `alert_disregard` is available now |
| `resolved`, `closure` | When present, the closing timestamp and reason (`recovered`, `ignored`, `disregarded` or `untracked`) |

A closure of `untracked` means monitoring ended while the outcome was unknown. When counting active problems, use `open`. Checking only for the absence of `resolved` would also count one-off events.

### Subjects

Both `alerts` and `ignore_add` accept the same `subject` object. Copy it from an alert when possible. A MAC address and one of its IP addresses are distinct subjects, so a filter for one will not match the other.

| Subject | Example |
| --- | --- |
| Device | `{"kind":"mac","mac":"02:00:00:00:00:01"}` |
| IP address | `{"kind":"ip","ip":"192.168.1.23"}` |
| Router port | `{"kind":"port","switch":"","port":"lan2"}` |
| Managed switch port | `{"kind":"port","switch":"switch1","port":"ether3"}` |
| Managed switch | `{"kind":"switch","switch":"switch1"}` |
| Logical network | `{"kind":"network","network":"wan"}` |

Port, switch and network names are limited to 64 UTF-8 bytes each, without ASCII control characters or DEL. An alert with no specific subject returns `{"kind":"none"}`. This value is invalid as a filter or ignore criterion. Omit `subject` to match any subject.

### alert_disregard

To accept a deliberate port change, pass the numeric `id` of an alert marked `disregardable` in [alerts](#alerts).

```sh
ubus call marmot alert_disregard '{"id":42}'
```

Success returns `{"ok":true}` and closes the alert as `disregarded`. Only open `port_down` and `speed_changed` alerts qualify. An unknown ID returns `Not found` and an ineligible alert returns `Invalid argument`. The [new expected port state](alerts.md#ignore-disregard-or-mute) takes effect immediately and is saved with the next important snapshot. A crash before that write can bring the alert back.

### ignore_list

Takes no arguments and returns all rules in a single `rules` array. Each rule has a numeric `id` and at least one of `alert_type` and `subject`. An omitted criterion matches any value.

```sh
ubus call marmot ignore_list
```

### ignore_add

An office printer with a static address might repeatedly trigger the missing lease rule. To silence only that combination, supply both the alert type and the printer's subject.

```sh
ubus call marmot ignore_add '{"alert_type":"ip_without_lease","subject":{"kind":"mac","mac":"02:00:00:00:00:01"}}'
```

The result contains the **rule ID**, for example `{"id":7}`. Adding an identical rule returns its existing ID. A new rule immediately closes matching open alerts as `ignored`. Passing only `alert_type` applies the rule across the network. Passing only `subject` suppresses all alert types for that subject. An empty request is invalid.

### ignore_del

Pass the numeric rule ID returned by `ignore_add` or `ignore_list`.

```sh
ubus call marmot ignore_del '{"id":7}'
```

The required `id` must fit an unsigned 32-bit integer. Success returns `{"ok":true}`. An unknown rule ID returns `Not found`. A persistent problem can raise another alert the next time it is reported.

## Notifications

### test_notification

Set `channel` to the [notification channel](notifications.md#chat-services) name from `status.channels`. This is the UCI section name.

```sh
ubus call marmot test_notification '{"channel":"chat"}'
```

The name is a UTF-8 string of up to 64 bytes without ASCII control characters or DEL. An unknown or disabled channel returns `Not found`. A test already in progress returns `Not supported`.

**`{"ok":true}` means the test started.** Read `status` again and find the channel by `name`. Its `test_state` is `none`, `sending`, `sent` or `failed`. Check `test_error` on failure. For normal delivery, the same report includes `type`, `enabled`, `min_severity`, `queued`, `sent`, `dropped`, `last_error` and, when available, `last_success` and `last_error_time`. Credentials are excluded.

### notifications_mute

To mute external notifications for an hour, pass the required boolean `mute` and an optional integer `minutes` from 1 to 1440. Omitting `minutes` when muting leaves the channels muted indefinitely.

```sh
ubus call marmot notifications_mute '{"mute":true,"minutes":60}'
```

To resume delivery, pass `false` without `minutes`.

```sh
ubus call marmot notifications_mute '{"mute":false}'
```

Both calls return `{"ok":true}` on success. Muting discards queued messages. Alert history, logging and test messages continue. A mute survives restart. During a timed mute, `status` includes `mute.until` in epoch seconds. See [muting notifications](notifications.md#muting-notifications) for delivery behavior when a mute ends.

## Handling failures

Check the command's exit status or the ubus status returned by your client. A failed handler may also supply a reply such as `{"error":"no such device"}`. The text is intended for diagnostics and can be lost over HTTP. LuCI clients should use `reject: true` in the RPC declaration or explicitly check for an error.

The following codes are ubus statuses, including the values returned in JSON-RPC `result[0]`.

| Code | ubus status | Meaning or typical cause |
| ---: | --- | --- |
| 0 | OK | The call succeeded. For [reload](#reload) and [test_notification](#test_notification), also check the application outcome |
| 2 | Invalid argument | Required field missing, wrong JSON type, invalid subject, out-of-range setting or ineligible alert |
| 4 | Not found | Unknown device, rule, alert or series, disabled or unknown channel, or module that is not running |
| 6 | Permission denied | The caller lacks permission to invoke the method. Check the [access controls](access-control.md) |
| 8 | Not supported | Storage unavailable, incomplete user data restore, annotation or ignore rule limit reached, or a channel test already in progress |
| 9 | Unknown error | A change could not be saved, or a reply exceeded the ubus size limit |

For `device_set`, `forget_device`, `ignore_add`, `ignore_del` and `notifications_mute`, distinguish two storage failures. If storage is unavailable or Marmot could not fully restore `user.jsonl`, the call is rejected before changing user data. If a write fails after the change, the response can say `changed in memory, not saved`. Read back the current state before retrying. Marmot tries to save it again on a later write or at shutdown.

For implementation details, see the [API declarations](../src/daemon/api.h), [handlers](../src/daemon/api.cc), [record serialization](../src/daemon/serialize.cc), [status fields](../src/daemon/status.cc) and [API tests](../src/daemon/api_test.cc).

[Back to Marmot](../README.md)
