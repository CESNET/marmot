# Marmot

Marmot is a set of OpenWrt packages for monitoring networks in homes, small businesses and schools. It requires little configuration. Monitoring and the LuCI web interface run entirely on the router and work offline without a separate server.

Marmot combines DHCP leases, Wi-Fi associations and other information already available on the router into a device inventory. It tracks changes over time and can alert administrators to problems that might otherwise go unnoticed.

For example, the switch port below is still connected, but its speed has dropped from 1 Gbit/s to 100 Mbit/s. That could explain why a backup suddenly takes much longer than usual.

<img src="docs/images/overview.png" width="650" alt="Marmot in LuCI showing a switch port that slowed from 1 Gbit/s to 100 Mbit/s, top talkers, router health and recent alerts">

## Features

- **Devices:** automatic device discovery, address and connection history, custom names and offline notifications for watched devices
- **Traffic:** top talkers, per-device traffic graphs and WAN saturation alerts
- **Network and router health:** link speeds and errors on router and managed switch ports, Wi-Fi channel use, CPU load, memory usage, temperature and free storage
- **Flow analysis:** peer and service statistics, open TCP port discovery, scan detection and alerts for contact with addresses on IP blocklists
- **Alerts:** problem and recovery history in LuCI, ignore rules and notification muting during maintenance
- **Notifications:** Discord, Slack, Mattermost, generic webhooks and e-mail
- **Administration:** delegated dashboard access, configuration through LuCI or UCI and integration with other tools through ubus

## Packages

The core daemon measures how much traffic each device generates. The recommended installation adds LuCI and flow analysis to show which peers and services account for that traffic.

| Package | Provides |
| --- | --- |
| `marmotd` | [Device inventory, traffic and health monitoring](docs/monitoring.md), alerts and webhooks |
| `luci-app-marmot` | Web interface under **Services → Marmot** |
| `marmot-mod-flows` | [Flow analysis](docs/flows.md) using ipfixprobe |
| `marmot-mod-snmp` | [Managed switch monitoring](docs/snmp.md) over SNMPv2c |
| `marmot-mod-email` | [E-mail notifications](docs/notifications.md#email) over SMTP |

## Requirements

Marmot targets OpenWrt 25.12 and has been tested on routers with as little as **16 MB of flash and 128 MB of RAM**. In the [December 2026 evaluation](docs/performance.md#about-the-measurements), the complete suite and its additional dependencies took about **5-6 MiB installed from APKs**, with an estimated **2 MiB built into compressed firmware**. Installing the APKs on a 16 MB router can leave too little overlay space for other packages, so building Marmot into the firmware is recommended on these devices.

Flow analysis processes individual packets and uses memory for each monitored network. On a router with 128 MB of RAM, start with one network and [check resource use under load](docs/performance.md#checking-the-router-under-load) before adding more. In the [throughput tests](docs/performance.md#measured-throughput), the WR3000H monitored four TCP streams at close to gigabit speed but handled less mixed traffic at comparable capture accuracy.

Disable hardware flow offloading for reliable traffic statistics, as offloaded packets can bypass the capture. Software flow offloading can stay enabled.

**Marmot conflicts with `nlbwmon`**, which resets the counters Marmot uses for per-device traffic. If present, remove `nlbwmon` and `luci-app-nlbwmon` before installing Marmot.

## Installation

[Feed the Marmots](https://github.com/CESNET/feed-the-marmots) provides the OpenWrt package definitions for Marmot and its flow monitoring dependencies.

### Building the packages

Use the OpenWrt SDK matching your router's release and target. Add the feed to `feeds.conf` or `feeds.conf.default` in the SDK directory.

```text
src-git marmot https://github.com/CESNET/feed-the-marmots.git
```

Run these commands in the SDK. In `menuconfig`, select `marmotd` and `marmot-mod-flows` under **Network → Marmot**, along with the optional SNMP and e-mail plugins as needed. Select `luci-app-marmot` under **LuCI → Applications**.

```sh
./scripts/feeds update marmot
./scripts/feeds install -a -p marmot
make menuconfig
make -j"$(nproc)"
```

### Installing the APKs on the router

To [build Marmot into firmware](docs/performance.md#building-marmot-into-firmware), use the APKs with Image Builder. For installation on a running router, copy these APKs from the same build under `bin/packages/` to an empty directory on the router.

- **Recommended packages:** `marmotd`, `luci-app-marmot` and `marmot-mod-flows`
- **Flow dependencies:** `ipfixprobe`, `ipfixprobe-output-unirec`, `libtrap` and `libunirec`
- **Optional plugins:** `marmot-mod-snmp` and `marmot-mod-email`

Run this command in that directory, adding any optional plugin APKs. The `ipfixprobe-*.apk` pattern includes the UniRec output package. Use `--allow-untrusted` only with APKs from a trusted source.

```sh
apk add --allow-untrusted \
    ./marmotd-*.apk ./luci-app-marmot-*.apk \
    ./marmot-mod-flows-*.apk ./ipfixprobe-*.apk \
    ./libtrap-*.apk ./libunirec-*.apk
```

The router downloads the remaining dependencies from its configured OpenWrt repositories.

## Getting started

Marmot starts automatically and monitors `lan` by default. The flows plugin configures ipfixprobe automatically. Open **Services → Marmot** in LuCI. Check **Overview** for warnings and **Devices** for clients as they appear.

All alerts and resolutions appear in the system log (`logread`). The following settings are optional.

- **Networks:** Select additional networks such as a guest VLAN under **Configuration → General**.
- **WAN saturation:** On the same page, enter the download and upload speeds of your internet connection to enable saturation alerts.
- **Device availability:** Open a device that should stay online, such as a NAS, and select **Watch this device**.
- **New devices:** Enable alerts for newly discovered devices under **Configuration → Advanced → Inventory rules**.
- **Notifications:** Add a channel under **Configuration → Notifications**, save and apply, then select **Send test**.

For manual configuration, edit `/etc/config/marmot` and run `ubus call marmot reload`. Check `ubus call marmot status` for warnings. Keep the configuration file private (mode `0600`) because it can contain credentials.

## Documentation

- [Monitoring devices, traffic and router health](docs/monitoring.md)
- [Alert rules, thresholds and resolutions](docs/alerts.md)
- [Notification channels and webhook format](docs/notifications.md)
- [Flow analysis, scan detection and IP blocklists](docs/flows.md)
- [Managed switches and SNMP compatibility](docs/snmp.md)
- [LuCI roles and access control](docs/access-control.md)
- [ubus API reference and examples](docs/ubus.md)
- [Hardware recommendations and performance measurements](docs/performance.md)
- [UCI configuration reference with defaults](docs/marmot.uci.example)

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for local builds, running the daemon outside OpenWrt and testing.

## License

Marmot uses the [BSD 3-Clause License](LICENSE), with the exceptions listed in [scripts/host-patches](scripts/host-patches/README.md).
