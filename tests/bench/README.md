# marmot-bench

A benchmark of Marmot on a real router. A generator (FlowTest) is cabled to the LAN port and the WAN
port of the router, replays traffic through it and measures what comes out. It answers how much
traffic the router forwards with and without Marmot, how many flows per second the flows module
keeps up with, how many devices and alerts Marmot handles, and what it costs in CPU and memory.

```
              generator (FlowTest)
          LAN port          WAN port
             | 10.0.0.0/16     | 198.18.0.0/30
         LAN port          WAN port .2
              DUT (OpenWrt)
```

## What it measures

The router is put in one of these states (the Marmot configuration and data are reset every time):

- `S0`: marmotd and ipfixprobe stopped, the router alone.
- `S0+`: `S0` with hardware flow offloading.
- `S1`: marmotd with its defaults and a webhook channel, the flows module off.
- `S2`: `S1` with the flows module on and ipfixprobe capturing on `br-lan`.
- `S3`: `S2` with software flow offloading.
- `S4`: `S2` with hardware flow offloading.

Hardware flow offloading is `flow_offloading` and `flow_offloading_hw` of fw4 (it takes the second
only with the first). fw4 falls back to software offloading on a router that cannot offload to
hardware, so after the firewall is reloaded the harness reads the flowtable that it loaded, which
must have `flags offload` and every port of `br-lan` and the WAN device (a device that netifd calls
a VLAN or a bridge by its lower devices, as fw4 resolves them, so a swconfig VLAN like `eth0.1` is
itself), and keeps its devices in `meta.json` (`hw_flowtable`). That shows that
hardware offloading is configured, not that the hardware forwards anything. The harness tries it
once at the start of a run (`hw_offload` in `meta.json`), and on a router where the flowtable has no
`flags offload` it skips `S0+` and `S4` ("skipped: hardware offloading unavailable"). A flowtable
that cannot be read, or that leaves out a port, stops the run, and so does a router on which no port
of `br-lan` or no WAN device is found. The other states turn both options off, `S3` turns on the
first only.

A router with hardware offloading (tested on the Archer C6 v3, MT7621) forwards a flow that it had
forwarded in hardware again when its packets come back, also after both options are off and fw4
loaded no flowtable, out of sight of conntrack and the capture. So every run reboots the router with
both options off before its first test (after it tried hardware offloading), and `set_state` reboots
it with the options of the next state when it leaves `S0+` or `S4` for any other state. After a
reboot the router must answer with another `boot_id` and its clock synced. A reboot takes about two
minutes, a full run of the default tests makes eight.

Every trial runs a ping from an emulated host to the generator (RTT p50, p95, p99), and a sampler
on the router that records once a second the CPU (total, softirq, marmotd, ipfixprobe, in percent of
all CPUs), the memory, the conntrack table and the status of marmotd, including how long the status
call took. The `forwarding` and `flows` tests fail a trial when it loses more than 0.1 % of the packets
(`--loss`), the other tests have their own criteria.

| test | what it does |
| --- | --- |
| `footprint` | the installed size of the Marmot packages and the free flash, once |
| `idle` | 60 s without traffic in each state |
| `forwarding` | in each state, for the profiles `small` (64 byte frames) and `mix` (a 1 Gbit/s traffic profile of FlowTest), the highest Mbit/s with a loss of at most 0.1 % |
| `tcp` | in each state, the TCP throughput of iperf3 (`--tcp-streams` streams, 4 by default) from an emulated host on the LAN to the WAN port of the generator, upload and download, routed and with NAT, 3 trials of 30 s each, recorded, not judged |
| `flows` | `S2`, the highest number of new flows per second (one UDP datagram each, without the ping) that the flows module counts: a loss within `--loss`, `records` of the module at least as many as the datagrams delivered, `dropped` 0 |
| `accuracy` | `S1` to `S4` (`--states`, not `S0` and `S0+`), the `mix` profile played once at 10 Mbit/s in each (about 7 minutes, 509 MB of frames at 10 Mbit/s, plus 90 s for the export), the bytes per host that the traffic module and the flows module counted, and the top 10 peers of the flows module, against the ground truth of the profile |
| `blocklist` | `S2`, two checks of the IP blocklists of the flows module: `ioc_hit` fires for the host that sent datagrams to a listed peer and not for the host that sent the same ones to an unlisted peer, and the alert reaches the receiver. The memory of marmotd and the files in `/tmp` with Spamhaus DROP loaded, against without it (3 minutes idle each) |
| `inventory` | `S1` and `S2`, hosts up to 10 % more than `max_devices` appear: devices, dropped, evicted, memory, the size of the saved inventory and the time to load it again after a restart |
| `alerts` | `S1` with new device alerts only, bursts of 16, 32, 64, ... new devices: the highest burst for which Marmot opens one alert per device, and the highest burst for which the webhook receiver gets one message per device (the trials at both ends of the second bracket are repeated too) |

The `flows` test gives the number of flows per second that the generator sent (the frames of the
LAN port without the ping), and a level fails when the generator sent less than 95 % of it. The
conntrack table at its limit does not fail a trial but is reported (`conntrack_full`, and
`conntrack_full_from`, the lowest level where the table was full). The number of entries depends on
the length of the trial and on `nf_conntrack_udp_timeout` (in `meta.json`), because a datagram that
goes one way stays in the table that long.

The `tcp` test runs a server of iperf3 at the address of the WAN port of the generator (198.18.0.1)
and the client in the namespace of the ping (10.0.0.10), so the TCP goes through the router like a
download of a host. In every state it measures upload and download (`-R`) as routed, the setting of
the other tests, then with the masquerading of the WAN zone on (`nat`), and turns it off again. A
trial is 30 s after 2 s that iperf3 leaves out (`-O 2`), `tcp_mbps` is what the receiver got,
`tcp_retransmits` the retransmissions of the sender. The table gives for each state, NAT and
direction the median, the least and the most Mbit/s of the repeats and the medians of the CPU and
the ping. A trial fails only when iperf3 failed. One long flow is the easiest traffic for a router:
it is offloaded in `S0+` and `S4` and costs the modules of Marmot one connection, so `tcp` is the
best case next to `mix`. The generator sends and receives every byte, `calibrate` measures what it
manages over the cable alone.

The capacity tests double the level until a trial fails, then bisect until the bracket is within 10
%, then repeat the trials at both ends of the bracket (`--repeats`, 3 by default). When a repeat at
the lower end fails, that level becomes the upper end, the lower end becomes the highest level below
it that passed in all its trials (a lower one is tried when none did), and the search bisects and
repeats again (at most twice). After that bound the reported level may be unconfirmed, with fewer
repeats than `--repeats`. The result is the highest level that passed in all trials and the lowest
that failed. When the ceiling passes (twice the speed of the ports, 20000 flows per second, 90 % of
`max_devices`), or when the generator could not send the level that failed (less than 95 % of it),
it is a lower bound. A router that cannot take more can also hold the generator back with pause
frames (the ports negotiate flow control), then the shortfall is a limit of the router: such a trial
fails as "the router paused the generator" with the pause frames that the generator received
(`paused`, `rx_flow_control_xoff` of its ports, the name of the counter of the driver `igc`), and
the result is no lower bound.

The traffic is made once and kept in `/var/cache/marmot-bench`: the profile is generated, then
rewritten for the testbed, so that the clients are 60 emulated hosts (10.0.0.0/16, a macvlan each),
the servers are in 198.18.0.0/15, the frames go through the router, and the checksums are right.
`accuracy` compares IP bytes, the length of the IP packets, which is what the traffic module and the
flows module count and what the profile reports. The upload of a host is what it sent, the download
what it received. `traffic_*` and `flows_*` are the two sources, `missing_pct` (and
`missing_up_pct`, `missing_down_pct`) is the share of the bytes that the source did not count, so it
is negative when it counted too much, `host_error_*` are absolute deviations of a host, and
`flows_top10_overlap` is how many of the top 10 peers the flows module got right. `S1` has no flows
module, so its `flows_*` are null. During the trial the harness polls the router every 10 s (the
polls are in `accuracy.json`). The traffic module gives rates between two dumps, one minute apart,
so its bytes are the rates integrated over the dumps after the replay began. The dumps have their
times in whole seconds, which makes the total uncertain by about 0.25 %, and one dump can show
two times a second apart, so times within 5 s are taken as one dump. When the polls did not see
a dump that marmotd counts (`traffic_dumps_missed`), the bytes of `traffic` are null, since the next
rate would be taken for both minutes. `traffic_overruns` is the change of the counter of the traffic
module that tells it lost conntrack events. A trial passes when it measured everything, whatever the
sources missed: it fails as "not measured" when the replay did not end by itself with exit status 0
(`replay_exit`), when dumps were missed or none ended after the replay (by the time of the dump), or
when a read of the flow statistics of a host failed (`flows_reads_failed`, every host is known to
Marmot, so no answer is a failure and not an empty history, and the `flows_*` are then null).

In `S3` and `S4` every poll also reads the replayed flows of the conntrack table, in a call of its
own after the dump status, so a scan that is slow or fails (after 30 s) leaves out only its own
numbers, not the dump.
`offload_flows_peak` is the most of them that showed `[OFFLOAD]` or `[HW_OFFLOAD]`,
`offload_flows_share` and `offload_bytes_share` are the medians over the polls during the replay of
their share of the flows and of the bytes in the table. The bytes of a marked flow include those
that were counted before it was offloaded, and a flow that is over stays in the table without the
mark, so they are only a rough measure. They are a share of the bytes that conntrack counted: a
driver that does not count what the hardware forwards leaves those bytes out of both.
`hw_offload_flows_peak` is the most that showed `[HW_OFFLOAD]`, which the kernel sets when the
driver accepted the rule of a flow. It does not show that the hardware forwarded a packet of it, a
driver can accept a rule before its hardware takes the flow, and the harness does not read the
tables of the hardware, which are particular to each driver. The other states do not read the
conntrack table, it costs the router CPU, so the `forwarding` test has none of these.

A lost SYN,ACK leaves a flow in `SYN_SENT`, and conntrack counts none of the packets after it (a
replay sends no packet again), so the bytes of `traffic` are only exact while almost nothing is lost.
A few flows carry most of the bytes, so near the capacity the result also depends on which of them
lose it.

The search, the synthetic blocklists and the fixture of the `blocklist` test are tested on the host,
no router or generator needed: `python3 -m unittest discover -s unit` in this directory.

### The blocklist test

The router has no internet on its WAN port, so the receiver of the generator (the webhook receiver
on the LAN address, port 8080) also serves the lists, as `/lists/<name>`, and the lists point there.

The first part runs `S2` with every other alert producer off (and the new device alert too, so that
`alerts_opened` moves only for `ioc_hit`) and the list `bench_fixture` with one `/32`, the listed
peer. Two emulated hosts send the same 20 UDP datagrams, one to the listed peer and one to an
unlisted one (both in 198.18.0.0/15, beyond the servers of the profiles), and the test waits for the
export. A trial fails before the replay when the list does not load with one entry or Marmot does
not know a host with its address, and as "not seen" when the flow statistics of a host (`ubus call
marmot module_device` with the module `flows`, every hour that it returns) lack its peer, so the
host without an alert cannot pass because its record was lost. Then the alerts of the daemon and
the messages that the receiver got are each counted per (device, list, direction, peer) and must be
exactly one `ioc_hit` of the listed host, and `alerts_opened` must rise by 1. `daemon_pass` and
`delivery_pass` are recorded apart, with the alerts and messages as found.

The second part needs the snapshot of Spamhaus DROP, which is not part of the repository: the
files are downloaded once by hand from the addresses that the LuCI app suggests and kept as they
are, with their attribution, in a directory that `--drop-dir` names:

```
drop.txt        https://www.spamhaus.org/drop/drop.txt
drop_v6.txt     https://www.spamhaus.org/drop/dropv6.txt
sources.txt     one line per file: its name, the URL and the date of the download
```

for example `drop.txt https://www.spamhaus.org/drop/drop.txt 2026-11-26`. Without `--drop-dir`
this part is skipped and `meta.json` says so. A directory that is given but lacks a list, or has a
missing or malformed `sources.txt`, stops the run at the start. `meta.json` also gets the URL, the
date, the size and the sha256 of both files (`drop_snapshot`). The part measures 3 minutes of idle
`S2` without lists, then adds the lists `drop_v4` and `drop_v6` with `uci` and a reload of marmotd,
waits until they are loaded, lets 30 s pass and measures 3 minutes again. The entries of a list are
not its lines: Marmot drops duplicates and prefixes inside another one, so the harness counts them
the same way (it reads the first word of a line, `#` and `;` start a comment) and `entries` must
equal `entries_expected` with 0 entries `left_out`. It does not merge neighbouring prefixes, which
Marmot keeps apart. marmotd must be the same process (PID and start time) before the first trial,
after the reload and after the second trial. The report gives the median and the spread (maximum
minus minimum) of the RSS of marmotd in each trial, their difference `rss_delta_kb`, the difference
of the files in `/var/run/marmot/blocklists` (`du -k`) and the least `MemAvailable`. A part that has
no RSS sample of marmotd, or no size of the directory (it is absent after the lists loaded, or `du`
failed), fails as not measured. Before the lists an absent directory counts as 0 kB, Marmot makes it
only when a download starts. The list is
small (about 1,750 entries of 18 bytes, 31 KiB), so a difference of the RSS within the spread of the
trial without lists is marked `rss_inconclusive`.

`traffic.synthetic_list()` writes a list of distinct IPv4 addresses in random order from the seed,
outside the special ranges of Marmot and 198.18.0.0/15, for experiments with larger lists.

## Setting up the generator

Debian 13 on x86-64 with two spare ports (and a management port that is never touched), as root.

```
apt install git cmake g++ make pkg-config ca-certificates libpcap-dev libxxhash-dev libglpk-dev \
  libssl-dev libnuma-dev libbpf-dev libxdp-dev libyaml-cpp-dev python3-dev \
  curl chrony nftables iproute2 tcpdump ethtool iperf3
systemctl disable --now chrony
```

Build FlowTest at the commit that the results are made with. Its `cmake/installation.cmake` asks for
exactly the Python of its development, so remove the `EXACT` of `find_package(Python 3.9 EXACT ...)`
first.

```
git clone https://github.com/CESNET/FlowTest && cd FlowTest
git checkout 59d4069d85ba94891f1122a4b6b1154f2c00dae4
sed -i 's/find_package(Python 3.9 EXACT/find_package(Python 3.9/' cmake/installation.cmake
cmake -B build -DCMAKE_BUILD_TYPE=Release -DENABLE_DPDK=OFF -DENABLE_NFB=OFF -DENABLE_RPMBUILD=OFF
make -C build -j2 ft-generator ft-replay
cmake -P build/tools/ft-generator/src/cmake_install.cmake
cmake -P build/tools/ft-replay/src/cmake_install.cmake
```

Download the profile of 1 Gbit/s of traffic of a company and check it:

```
mkdir -p /opt/bench-data && cd /opt/bench-data
curl -O https://www.liberouter.org/repo/flowtest/profiles/1G_Company_MorningTraffic/profile_trimmed_360s_10s.csv
echo "7db5180bf1f0cc99d60da222d3343b404231c0201fe8762886d32b7ee00cb538  profile_trimmed_360s_10s.csv" | sha256sum -c
```

The harness needs about 4 GB of RAM (ft-replay loads the whole pcap) and 2 GB of disk for the cache.
chronyd is confined by AppArmor on Debian, so the harness writes its configuration into
`/etc/chrony/marmot-bench.conf`.

## The router

A router with OpenWrt 25.12, the packages of Marmot (`marmotd`, `marmot-mod-flows` with `ipfixprobe`,
and the others for the footprint) and its default configuration (LAN 192.168.1.1/24, root without a
password, SSH). Wi-Fi is never touched. The harness gives the generator 192.168.1.2/24 on the LAN
port and looks for the router with the MAC address of its `br-lan` (`--dut-mac`) at 192.168.1.1 and
at 10.0.0.1, so that it never changes or resets another router that answers there. It reads the
router (board, packages, MAC addresses), sets the addressing of the benchmark
(LAN 10.0.0.1/16, WAN 198.18.0.2/30 with the generator as gateway, no masquerading, forwarding
from the WAN to the LAN, NTP from the generator) and moves the generator to the benchmark
addressing. Packages that are missing skip their tests and states ("skipped: package missing").

## Running it

```
MAC=02:11:22:33:44:55                                # the MAC address of br-lan of the router
./marmot-bench run --lan eth1 --wan eth2 --dut-mac $MAC            # everything, hours
./marmot-bench run --lan eth1 --wan eth2 --dut-mac $MAC --quick    # a dry run
./marmot-bench run --lan eth1 --wan eth2 --dut-mac $MAC --tests idle forwarding --states S0 S2 \
  --profiles mix
./marmot-bench calibrate --lan eth1 --wan eth2       # the ports cabled to each other, no router
./marmot-bench calibrate --lan eth1 --wan eth2 --tests tcp --tcp-streams 1
./marmot-bench reset --lan eth1 --wan eth2 --dut-mac $MAC
./marmot-bench report results/<run>...
```

`--lan` is the port of the generator that is cabled to the LAN port of the router, `--wan` the other
one. `--quick` runs the `mix` profile in `S0` and `S2`, one trial per level and a coarse search, for
`idle`, `forwarding`, `flows` and `alerts`. `--linear-step` makes the search of `forwarding` start
at that many Mbit/s and climb by it until a trial fails, without bisecting, for a curve with evenly
spaced levels (e.g. `--tests forwarding --states S2 --profiles mix --linear-step 10`). `--drop-dir`
is the snapshot of Spamhaus DROP for `blocklist` (see above). `--states` is for `idle`,
`forwarding`, `tcp` and `accuracy` (which has no `S0` and `S0+`), the other tests use their own
state. `calibrate` finds what the generator itself can send and receive, so that a result at that
level is known to be a limit of it, `--tests` picks `forwarding` (ft-replay) or `tcp` (iperf3,
through a namespace on the LAN port to the WAN port, without NAT), both by default.
`--packet-steering` sets `packet_steering` of the router (0, 1 or 2) before the reboot at the start
of the run, without it the router keeps its own (OpenWrt's default is 1), `meta.json` records it
with `netdev_max_backlog`.

At the end, or after a failure or Ctrl-C, the run resets the router with `firstboot -y && reboot`,
removes what it made on the generator (namespaces, addresses, chronyd), gives the LAN port
192.168.1.2/24 and waits until the router answers at 192.168.1.1 again. `--no-reset` skips that.
The reset goes to the router with the MAC address `--dut-mac`: the command on the router checks the
address again and leaves a file, `/etc/marmot-bench-reset`, that `firstboot` deletes with the rest
of the overlay. The reset is done when the router at 192.168.1.1 has the same MAC address, another
`boot_id`, and no such file (`firstboot` returns 0 even when it deleted nothing). It fails when no
router has the MAC address, and after 5 minutes when the router does not come back reset. A run
that finds another router stops before it changes anything and does not reset.

The run logs every step with a timestamp, also into `run.log` of its results, and before each wait
that does not end at once, what it waits for and for how long. A wait for the router that runs out
names the link of the LAN port and how often it changed. An error is logged when it happens, before
the cleanup. After Ctrl-C (or SIGTERM) the run logs each step of the cleanup, and a second Ctrl-C
stops the reset and logs the command that resets the router later. The run exits with 1 after an
error and 130 after Ctrl-C.

## The results

`results/<UTC time>-<board>/` holds:

- `meta.json`: the board, OpenWrt release, packages (the Marmot commit is in their version), disk and
  memory, the Marmot configuration of every state, the parameters, the profiles with seed and the
  sha256 of the source, the facts of the generator, and the provenance of the DROP snapshot.
  `ended` is `completed`, `interrupted` or `failed: <error>`, results without it come from a run
  that was killed.
- `run.log`: the log of the run.
- `summary.json`: every trial and the search results (`passed`, `failed`, the levels with their
  repeats) per test, state and profile. A value that was measured as zero is 0, one that could not
  be measured is `null`.
- one directory per trial with `samples.txt` (what the router sampled, raw), `ping.txt` and its
  `summary.json`: offered and forwarded Mbit/s and kpps, the loss and the counters of the ports, the
  ping, the CPU, memory and conntrack, the time of the status call, and the change of the counters of
  Marmot (flows records, dropped, alerts opened, devices, channels, without `flows.capture_drops`,
  the `capture_drops` of the trial below is the measured one), and how many dumps of the
  conntrack table ended during the traffic (`traffic_dumps`). In `S2` to `S4` it has the packets
  that ipfixprobe read (`capture_packets_read`) and the packets that the kernel dropped because the
  capture ring was full (`capture_drops`), from `ubus call ipfixprobe.marmot stats` (the totals since
  ipfixprobe started) before the trial and 2 s after the traffic, which is `null` when either answer
  is missing or invalid or ipfixprobe restarted. The drops explain a shortfall of the records, they
  do not decide a trial. A trial fails when a service that the state needs (`marmotd` from `S1` on,
  `ipfixprobe` in `S2` to `S4`) restarted (`restarted`), which is when its pid or start time is not
  the same before and after the trial, or when it is missing before. The harness finds the processes
  through procd (the service `marmot`, and the instance `marmot` of the service `ipfixprobe`), and
  hands their pids to the sampler. The change of the counters is `null` when marmotd restarted.

`report` prints one Markdown table per test (the bracket and the key metrics at the highest level
that passed) and writes a CSV file of each next to the results. A passed level is confirmed when it
has at least `repeats` trials and all of them passed, otherwise the table writes it as
`75 (unconfirmed)`. The failed level shows how many of its trials failed (`72 (1/3 failed)`), one
failure is enough to fail it. The verdicts come from the final levels of each search. The forwarding
and flows tables give the range of the trial lengths at both ends (`passed_seconds`,
`failed_seconds`), since a trial ends early when the traffic runs out. In the CSV the levels stay
numbers and the confirmation (`passed_confirmed`, `delivery_passed_confirmed`) and the failure count
(`failed_count`, `delivery_failed_count`) are columns of their own. The parts that a run skipped are
listed in a section of their own.

## Limits

- There is no NAT, except in the second half of `tcp`. A replayed reply cannot be translated back,
  so the masquerading of the WAN zone is off, and the numbers are those of routing and firewalling.
- The firewall forwards from the WAN to the LAN. A replay at a fixed rate does not keep the gaps of
  the profile, so a reply of `small` can reach the WAN port before its request has passed the LAN
  port, and some flows of `mix` start with a packet of the server. The default firewall rejects such
  replies, which would count as loss. Conntrack and the rules of fw4 still see every packet.
- Conntrack does not check the TCP windows (`nf_conntrack_tcp_be_liberal`). ft-generator gives its
  TCP a window of 64512 bytes without scaling, and a side often sends more than that before the
  other one answers, so conntrack would take half of the packets of `mix` as invalid: they would
  be forwarded, but on another path through the firewall, and be missing in the counters of
  conntrack. `conntrack_invalid` is the number of packets of a trial that were invalid anyway.
- The first reply of a flow of `mix` comes about 8000 packets after its first packet (fewer at the
  start of the trace). A real reply takes a round trip, but a replay at a fixed rate sends it right
  behind its request. When two CPUs handle the two at once, conntrack drops one of them and takes
  more as invalid. 8000 is more than what can wait in a router with four CPUs (a receive ring and the
  backlog of each CPU). `conntrack_clash` is the number of inserts of a trial that failed
  (`insert_failed`), so a router for which the gap is too small shows many of them.
- The flow statistics keep 64 devices, so there are 60 emulated hosts. With more of them than places,
  `accuracy` would measure that limit.
- The capture drops are recorded, not judged: the verdict of the `flows` test stays the flow records
  against the datagrams that came through, and a shortfall of the capture shows there first.
- The router is reset with `firstboot` after a run, so use one that may be reset.
- With hardware offloading the CPU still handles the packets that the PPE does not take, the first
  packets of every flow and the short flows, and they come in bursts. On the MT7621 (Archer C6 v3)
  OpenWrt's default `packet_steering` 1 hands every received packet to the backlog of one CPU, which
  holds `netdev_max_backlog` (1,000) packets, and a burst overfills it while the CPU is idle on
  average. Such a packet is counted in the `dropped` of `/proc/net/softnet_stat`. The limits of
  `mix` were 162 (`S0+`) and 94 Mbit/s (`S4`) with it and 450 and 325 Mbit/s with `packet_steering`
  2, where the CPU is the limit, and `small` lost 0.07 to 0.12 % with it and nothing with 2. A trial
  flushes conntrack first, so all flows of `small` start on the CPU at once. A larger
  `netdev_max_backlog` does not help that burst.
- The generator has its own limits (CPU, network cards), `calibrate` tells what it manages. Use the
  same generator and cables every time to compare results.
