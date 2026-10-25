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
apk add --allow-untrusted ./marmotd-*.apk ./luci-app-marmot-*.apk
```

`marmotd` alone (with `luci-app-marmot`) fits devices with 16 MB of flash. A plugin is enabled just
by installing its package, for example `marmot-mod-snmp` for managed switches. Finish the setup in
LuCI under Services → Marmot.

### Running Marmotd locally

Running the daemon on host machine (outside of OpenWrt) is cumbersome due to OpenWrt's
dependencies that have to be installed too (libubox, ubus and uci).
It is, however, possible, and actually necessary for the development.
See [CONTRIBUTING.md](CONTRIBUTING.md) document for all the details.
