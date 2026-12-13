# Host patches

Patches for the OpenWrt libraries that `scripts/build-host-deps.sh` builds to run marmotd on a development host (see [CONTRIBUTING.md](../../CONTRIBUTING.md)). They are needed only there: nothing in this directory is part of the OpenWrt packages. Each subdirectory is named after the project that its patches apply to.

## License

A patch is distributed under the license of the project that it applies to:

| Directory | Project | License |
|---|---|---|
| `ubus` | [ubus](https://git.openwrt.org/project/ubus.git) | LGPL-2.1 |
