# Contributing to Marmot

## Development setup

CI uses `ubuntu:26.04`, where all tools come from the distribution (GCC 15.2 and 14.3, clang,
clang-format and clang-tidy 21, cppcheck 2.19, CMake 4.2):

```sh
sudo apt install build-essential g++-14 clang cmake ninja-build git python3-venv \
    clang-format clang-tidy cppcheck doxygen libjson-c-dev snmpd
```

`snmpd` is optional: when `/usr/sbin/snmpd` exists, the SNMP interop tests (`ctest -R snmp_interop`)
run against a private instance that they start and kill, and CI fails without it. The same goes for
the SMTP interop tests (`ctest -R smtp_interop`), which need `python3` and the `openssl` tool and
start a server of their own.

On Ubuntu 26.04, GCC is 15.2 by default, but OpenWrt toolchain uses GCC 14, so both are used here.
Strictly speaking, GCC 14 or newer is required.

pre-commit and ruff come from PyPI, in a virtual environment inside the repository. pre-commit
installs cpplint, shellcheck and a ruff of the same version into its own environments.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.dev.txt
pre-commit install
```

clang-tidy reads `build/compile_commands.json`: configure the `dev` preset before committing, and
again after adding source files.

## Build and test

| Preset | Purpose |
|---|---|
| `dev` | Debug in `build/`, used by clang-tidy |
| `asan` | Debug with ASan and UBSan |
| `release` | `-Os`, like the OpenWrt packages |
| `daemon` | `-Os` without the tests, to run marmotd on the host |
| `gcc14` | GCC 14, the compiler and libstdc++ of OpenWrt 25.12 |
| `clang` | clang, which rejects some code that GCC accepts |
| `coverage` | Debug with gcov, for the coverage report |

```sh
cmake --preset asan
cmake --build --preset asan
ctest --preset asan
```

Test coverage comes from gcovr (in `requirements.dev.txt`, 8.8 or newer, older ones crash on our
data), configured by `gcovr.cfg`. CI runs the same command, prints the table and the summary, and
keeps the HTML report as the `coverage-html` artifact.

```sh
cmake --preset coverage
cmake --build --preset coverage
ctest --preset coverage
gcovr --txt --html-details build-coverage/html/
```

Unit tests sit next to the code as `<name>_test.cc`. `tests/` holds the shared test support and
the scenario tests, the plugin loader test and the test of `marmotd` as a process. Each layer
(`src/core`, `src/openwrt`, `src/modules`, `src/daemon`) links only the layers before it. A plugin
links none of them and includes only headers, because `marmotd` exports the core, the sinks and
the OpenWrt wrappers. C++ objects cross that boundary, so a plugin works only with the `marmotd`
built from the same source and SDK, and its package requires that exact `marmotd` version.

A plugin may add a channel type to the notifications. It implements `ChannelType`
(`modules/sinks/channel.h`), which checks the options of a channel, renders a message and delivers
it asynchronously, and lists a factory for it in `PluginInfo::channel_types`. marmotd creates the
type when it loads the plugin, adds it to the notifier and owns it. Before it unloads the plugin it
removes the type, which destroys the channels of the type, so that no code of the plugin runs
afterwards. The configuration reads the options of a `notifier` section as they are, and the type
checks them. `marmot-mod-email` is the example.

## Host prefix

To run marmotd on a development machine against a private `ubusd`, with no root and no OpenWrt,
`FEED_DIR=<feed-the-marmots checkout> scripts/build-host-deps.sh` builds libubox, ubus, uci,
libnl-tiny, ustream-ssl, uclient, libtrap, libunirec and ipfixprobe into `~/.local/owrt-host`
(`PREFIX`), with the feed's patches and a host-only ubusd patch that trusts clients of its own
user. The presets add that prefix to `CMAKE_PREFIX_PATH`. A git-ignored `CMakeUserPresets.json`
can point elsewhere.

The build needs the prefix, where CMake looks for libubox, ubus, uci and uclient (json-c comes from
the system package `libjson-c-dev`). With the tests on, it also requires `ubusd` and the `ubus` tool
from the prefix, and the configuration fails without them. `-DMARMOT_BUILD_TESTS=OFF` or the
`daemon` preset builds without them. The script lists the packages that it needs. CI builds the
prefix once and caches it.

## Cross-built tests

The plugin tests that need neither the loop nor ubus (`marmot_flows_test`, the load order test and
`marmot_snmp_test`) also run on the architectures of OpenWrt, to catch unaligned reads and byte
order bugs on MIPS. `scripts/cross-test.sh <sdk-dir>` builds them in `build-cross-<target>` with the
toolchain of an OpenWrt SDK (`-DMARMOT_TARGET_TESTS_ONLY=ON`) and runs them with `qemu-user`
(package `qemu-user`). The SDK needs libtrap and libunirec, which
`make package/nemea-framework/compile` builds after the feed of Marmot is added to it. CI does this
for `ramips/mt7621` (little endian MIPS) and `ath79/generic` (big endian MIPS).

## Run marmotd on the host

With the prefix in `~/.local/owrt-host`, `marmotd` runs as a normal user against a private `ubusd`,
and `ubus` talks to the same socket:

```sh
cmake --preset daemon
cmake --build --preset daemon
P=~/.local/owrt-host; W=$(mktemp -d)
mkdir -p "$W"/{conf,state,run,plugins}
printf "config main 'main'\n\tlist network 'lan'\n" > "$W/conf/marmot"
$P/sbin/ubusd -s "$W/ubus.sock" &
build-daemon/src/daemon/marmotd --ubus-socket "$W/ubus.sock" --uci-confdir "$W/conf" \
    --state-dir "$W/state" --run-dir "$W/run" --plugin-dir "$W/plugins" --log-stderr &
$P/bin/ubus -s "$W/ubus.sock" call marmot status
```

The options are `--ubus-socket` (default: the one of libubus), `--uci-confdir` (default
`/etc/config`), `--state-dir` (default: the `storage` option), `--run-dir` (default
`/var/run/marmot`), `--plugin-dir` (default `/usr/lib/marmot/modules`), `--log-stderr` and `--help`.
Without an NTP daemon the wall time counts as synced when `$W/run/time-synced` exists, and as usable
after an hour (see `files/etc/hotplug.d/ntp/25-marmot`). `kill -TERM` stops `marmotd` and writes the
state. `ubus -s "$W/ubus.sock" -v list marmot` lists the methods, such as `devices`, `alerts`,
`device_set` and `reload`.

### Mocked DHCP and Wi-Fi services

A host has no netifd, dnsmasq or hostapd, so `tests/mock/marmot-mock-ubus` (built with the `dev`
preset) registers the ubus objects of a JSON scenario instead, with a fixed reply per method (see
`tests/mock/marmot_mock_ubus.cc`). With `tests/mock/scenarios/home.json` pointed at the real LAN
interface, `ubus call marmot devices` shows the neighbours of the host next to a mocked lease and
two mocked Wi-Fi stations. Start the mock before `marmotd` and write the lease after it started
(wifi polls every 10 s and follows objects that appear later, the lease shows at the next read, at
most a minute later):

```sh
cmake --preset dev && cmake --build --preset dev --target marmot-mock-ubus
LAN=eth0; NET=192.168.1   # the LAN interface and the first three bytes of its /24 (see `ip route`)
sed "s/br-lan/$LAN/g; s/phy0-ap0/$LAN/g; s/192\.168\.1\./$NET./g" \
    tests/mock/scenarios/home.json > "$W/home.json"
printf "config main 'main'\n\tlist network 'lan'\nconfig module 'dhcp'\n\toption lease_file '%s'\n" \
    "$W/dhcp.leases" > "$W/conf/marmot"
: > "$W/dhcp.leases"
build/tests/mock/marmot-mock-ubus --ubus-socket "$W/ubus.sock" "$W/home.json" &
$P/bin/ubus -s "$W/ubus.sock" wait_for network.interface dnsmasq hostapd.$LAN
# Start marmotd as above, then write the lease that the acknowledgement names:
echo "4102444800 02:5a:11:22:33:44 $NET.200 marmot-test-client1 *" >> "$W/dhcp.leases"
```

`traffic` needs privileges (conntrack) and shows the state `error` in `status` as a normal user,
the other modules run.

## Code style

[Google C++ Style](https://google.github.io/styleguide/cppguide.html), with these changes:

- C++23, limited to what GCC 14 supports
- braces on all conditionals and loops
- 100 columns
- 4-space indentation, access specifiers at half of it
- camelCase functions and methods (`monotonicNow()`)
- `#pragma once` instead of include guards.

Avoid `<iostream>`, `<sstream>` and `std::regex`: they are large on the router. Format strings with
`std::format` (not `snprintf`), always with a compile-time format string, never `std::vformat`.

## No exceptions

Marmot code is built with `-fno-exceptions`. Only Catch2 and the `*_test.cc` files use exceptions.

- Fallible functions return `std::expected<T, Error>`, absent values are `std::optional`.
- Constructors cannot fail: fallible construction goes through a static `create()`.
- No calls that report errors only by throwing: `at()`, `std::sto*()` (use `std::from_chars()`),
  unchecked `value()`, runtime format strings. Without exceptions they abort.

## Comments

Everything declared in `src/` and `tests/support/`, private members included, is documented with
Doxygen comments, always in the `@` form:

- Classes, structs, enums, functions, methods, aliases and namespace-scope variables: a leading
  `///` block. Its first sentence, up to the first full stop followed by a space, is the brief, so
  there is no `@brief` tag. It is necessary to keep `e.g.` and similar abbreviations out of it.
  Details may follow after a blank `///` line.
- Members and enumerators: a trailing `///<` comment.
- `@param`, `@return` and `@tparam` where they say more than the brief. Names must match, and
  `@return` is never used on `void` functions.
- Comments say why and state contracts (units, ownership, when `std::nullopt` is returned), not
  restate the name.
- Comments inside function bodies are plain `//`.

Clang builds check the comments with `-Wdocumentation`. Doxygen generates the API docs from the
`Doxyfile`: run `doxygen` in the repository root or `cmake --build --preset dev --target docs`, and
open `build-docs/html/index.html`. An undocumented item is an error, and CI fails on it.

## Commit messages

[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) specification is followed:

- Title: `<type>[(<scope>)]: <imperative, lower case>`, e.g. `feat(core): add injectable clock`.
  The scope is optional.
- Body, if needed: description of the changes. Generally written in third person ("Adds ...",
  "Makes it possible to ...").
- At most 74 characters per line.

## License

Contributions are accepted under the license of the files that they modify: the BSD 3-Clause
License (see [LICENSE](LICENSE)), with the exceptions named in the [README](README.md#license).
