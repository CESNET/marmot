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
[docs/marmot.uci.example](docs/marmot.uci.example). Credentials live in
`/etc/config/marmot_secrets`, described in
[docs/marmot_secrets.uci.example](docs/marmot_secrets.uci.example).

## Quick start

With the tools listed in [CONTRIBUTING.md](CONTRIBUTING.md#development-setup) and the
[host prefix](CONTRIBUTING.md#host-prefix) with libubox, ubus and uci:

```sh
cmake --preset dev
cmake --build --preset dev
ctest --preset dev
```

For the pre-commit hooks and the OpenWrt libraries needed to run `marmotd` on a development
machine, see [CONTRIBUTING.md](CONTRIBUTING.md).
