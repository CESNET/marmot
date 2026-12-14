# Hardware requirements and performance

A router running Marmot has two jobs to do with the same CPU and memory. It has to forward packets quickly enough to keep up with the internet connection, and it has to collect enough information about those packets to give an accurate picture of the network. On a busy router, monitoring is usually the first one starting to suffer.

The core reads counters and tables that OpenWrt already maintains. The optional [flows plugin](flows.md) also runs ipfixprobe, which examines individual packets. This difference accounts for much of the variation in how well Marmot performs on inexpensive routers.

## About the measurements

The figures in this guide come from the December 2026 evaluation of Marmot, which included tests on four routers and a separate 14-day deployment. The routers ran OpenWrt 25.12.5, Marmot packages built from revision [`23a54bec`](https://github.com/CESNET/marmot/tree/23a54bec5c4abcea1854bf8c80aab2ce46cb863d) and ipfixprobe 5.8.0 with the patches from [Feed the Marmots](https://github.com/CESNET/feed-the-marmots).

These results describe that combination of software and hardware. They illustrate how the workload affects performance and can help when choosing between routers with similar specifications. Package sizes and resource use change as Marmot, its dependencies and OpenWrt evolve. To assess a particular installation, [check your router under load](#checking-the-router-under-load).

## Choosing packages

Marmot was designed for inexpensive routers, including devices with 16 MB of flash and 128 MB of RAM. Whether a particular build fits depends on the firmware image and the other software installed. Whether flow monitoring is practical also depends on the processor, the number of monitored networks and the traffic they carry at busy times.

If keeping up with the internet connection takes priority, start with `marmotd` and LuCI. Device discovery, per-device traffic graphs, router health, alerts and webhooks all work without ipfixprobe. The SNMP and e-mail plugins can also be installed independently of flow monitoring.

### Recommendations based on the tested routers

The suggested uses below reflect the workloads in the [evaluation](#test-conditions). For a different model, compare the processor as well as the amount of memory and flash.

| Tested router | SoC | RAM | Flash | Suggested use |
| --- | --- | --- | --- | --- |
| GL-MT300N-V2 | MT7628 (1 MIPS core, 580 MHz) | 128 MB | 16 MB | Core and LuCI. Flow capture can add noticeable latency under load |
| Archer C6 v3 | MT7621 (2 MIPS cores, 4 threads, 880 MHz) | 128 MB | 16 MB | Core and LuCI, plus flows on slower connections |
| WR3000H | MT7981B (2 Cortex-A53 cores, 1.3 GHz) | 256 MB | 128 MB | All packages |
| Raspberry Pi 4B | BCM2711 (4 Cortex-A72 cores, 1.5 GHz) | 4 GB | SD card | All packages across several networks |

The two smallest routers had the same amount of RAM and flash, yet they handled very different workloads. On the single-core GL-MT300N-V2, flow monitoring increased the delay of ping replies under load enough to affect interactive use. The Archer C6 v3 had enough processing capacity to provide useful flow statistics on slower connections.

## Flash storage

Installing APKs on a running router uses the writable overlay, which OpenWrt also needs for configuration changes, saved data and additional software. [Building Marmot into the compressed firmware image](#building-marmot-into-firmware) leaves more room on the overlay for other packages.

Before installing APKs, run `df -h /overlay` and check the available space. Allow room for [saved data](monitoring.md#history-and-storage) and temporary writes. After installation, run the same command again to see how much space remains. To inspect the installed size of an individual package, use a command such as `apk info -s marmotd`. That figure covers the daemon package alone. Dependencies already in your firmware do not need to be installed again.

### Measured package sizes

The December 2026 measurements included all dependencies absent from the default OpenWrt 25.12.5 images for `mipsel_24kc` and `aarch64_cortex-a53`. Installed sizes came from `apk info -s`. The compressed columns give the sizes of the APK files, which served as estimates of the space the packages would occupy in firmware. The actual size depends on how the image compresses.

| Package group | MIPS installed | MIPS compressed | ARM64 installed | ARM64 compressed |
| --- | ---: | ---: | ---: | ---: |
| Daemon, LuCI and core dependencies | 2,910 KiB | 1,009 KiB | 3,143 KiB | 1,057 KiB |
| Flows, ipfixprobe and dependencies | 1,990 KiB | 791 KiB | 2,397 KiB | 847 KiB |
| SNMP | 97 KiB | 56 KiB | 132 KiB | 62 KiB |
| Email | 113 KiB | 63 KiB | 144 KiB | 68 KiB |
| **Complete suite** | **5.0 MiB** | **1.9 MiB** | **5.7 MiB** | **2.0 MiB** |

For the complete suite, the compressed size was roughly a third of the installed size. On the 16 MB Archer C6 v3, the stock OpenWrt 25.12.5 image left over 7 MiB for the overlay. The full APK installation required about 5.0 MiB, and the default limits allowed roughly another 0.5 MiB for inventory and alert snapshots. That left enough space for Marmot, but little room for additional packages.

### Building Marmot into firmware

If you already have the APKs from the [SDK build](../README.md#installation), the OpenWrt Image Builder can include them in an image for your router. Use the Image Builder for the same OpenWrt release and target as the SDK.

1. Copy the Marmot APKs and their feed dependencies into the Image Builder's `packages/` directory.
2. Run `make info` in the Image Builder and find your exact device profile.
3. Replace `your_device_profile` below and adjust the package list. This example includes all plugins.

```sh
make image PROFILE="your_device_profile" \
    PACKAGES="marmotd luci-app-marmot marmot-mod-flows marmot-mod-snmp marmot-mod-email"
```

The result is under `bin/targets/`. Verify that the image matches your device and hardware revision before using it.

## Memory

The memory cost of flow monitoring depends in part on how the network is divided. Monitoring nine small VLANs requires more memory than monitoring the same devices on a single LAN, since ipfixprobe maintains a separate capture and flow cache for each monitored network.

On a router with 128 MB of RAM, start with one network and check free memory before adding more. Keep the default [blocklist limits](flows.md#list-format-and-limits) on small routers. The downloaded files also use RAM, and loading large updates can briefly delay the daemon.

### Memory use in the evaluation

In the router tests, `marmotd` used 4.2-4.9 MiB of resident memory while idle and at most 7.9 MiB under load. The feed's build of ipfixprobe used 13-14 MiB idle and up to 32 MiB under load. These measurements include shared libraries.

The effect of monitoring several networks was particularly apparent in a 14-day deployment on a Raspberry Pi 5 with nine monitored networks, 46 devices and one managed switch. The daemon used 6.1 MiB of resident memory, close to the values observed on the bench, while ipfixprobe used 120.5 MiB.

Despite the number of networks, the average load was only about 3,000 packets per second. The capture processed about 3.2 TB and missed 665 of roughly 3.6 billion packets. The number of networks mattered a great deal for memory use, while the packet rate was comfortably within the capacity of this router.

## Forwarding and capture

A speed test measures how quickly the router forwards traffic. It cannot establish how much of that traffic Marmot observed. The kernel can keep forwarding packets even when ipfixprobe falls behind and the capture buffer fills up. The client may finish a download at the expected speed while the flow statistics account for only part of it.

When comparing routers, consider the kind of traffic they will handle. A few large transfers typically carry many bytes in each packet. A workload with smaller packets can require the router to process many more packets every second for the same data rate.

### Measured throughput

The table gives rates in Mbit/s for mixed traffic, with both directions added together. The first two numeric columns show how much traffic each router forwarded with at most 0.1% packet loss. A separate test with offloading disabled measured the rate at which capture loss stayed around or below 1%. Each column uses the better of the packet steering settings tested for that measurement.

| Router | Stock forwarding without offloading | Forwarding with flows and software offloading | Capture at roughly 1% loss or less without offloading |
| --- | ---: | ---: | ---: |
| GL-MT300N-V2 | 59 | 47 | 17 |
| Archer C6 v3 | 275 | 238 | 74 |
| WR3000H | 450 | 475 | 290 |
| Raspberry Pi 4B | 900 | 800 | 450 |

### What these numbers mean for a 100 Mbit/s connection

The Archer C6 v3 forwarded 238 Mbit/s with flow monitoring and software offloading enabled. That was enough to forward a 100 Mbit/s download in this workload. In the separate capture test, however, the router kept capture loss near or below 1% only up to about 74 Mbit/s.

The capture test ran without software offloading, so 74 Mbit/s is a useful reference point rather than a fixed limit for every configuration. If your connection regularly runs at 100 Mbit/s, check the [capture counters under load](#checking-the-router-under-load) before relying on the flow totals. A brief peak during a backup may have little effect on a day's statistics, whereas sustained losses during every backup can leave a substantial gap.

### Why a gigabit speed test can give a different result

The WR3000H reached 938 Mbit/s with complete flow statistics for four long TCP streams. With mixed traffic it kept capture loss low up to about 290 Mbit/s. A gigabit speed test with a handful of connections would therefore have given an optimistic estimate of how much mixed traffic this router could monitor.

## Offloading and accuracy

For reliable monitoring, **disable hardware flow offloading and enable software flow offloading** in the OpenWrt firewall settings. Software offloading reduces the work the kernel does for established connections.

Hardware offloading can increase forwarding capacity further by letting dedicated hardware handle established connections. After the first few packets, most traffic on those connections can bypass the capture entirely. The capture buffer may have no drops to report because the packets never reached it.

### Accuracy in the evaluation

Software offloading recovered some of the forwarding capacity lost to packet capture. At 10 Mbit/s of mixed traffic with software offloading or no offloading, device byte counts were within 0.25% of the generated totals and flow byte totals within 0.05%. With hardware offloading selected, flow statistics missed about 99% of bytes on three of the four systems. Even on the Raspberry Pi 4B, that setting let packets bypass capture on the bridge.

The effect on conntrack depends on the driver. On stock OpenWrt 25.12.5, the Archer C6 v3 undercounted bytes and the WR3000H overcounted them. Initial packets can still reveal peers and services, so seeing those entries does not establish that byte totals are accurate.

## Checking the router under load

Choose a repeatable task that resembles a busy period on your network, such as a large backup while other clients are active. A wired client helps keep changes in Wi-Fi conditions from affecting the comparison.

1. **Establish a baseline.** With flow monitoring off, record the transfer rate and ping latency to a host beyond the router, both at idle and during the transfer. If the plugin is installed, follow the [instructions for stopping capture](flows.md#managing-the-capture) so ipfixprobe does not keep running in the background.
2. **Repeat with flow monitoring enabled.** Check that the Flows module is receiving records, then repeat the same transfer with the same offloading settings. Compare throughput and latency. If the transfer rate stays high but ping replies take much longer, other users may still notice the difference.
3. **Check resource use.** Watch **Services → Marmot → Overview** or run `top` on the router during the transfer. Use `free` to compare memory availability before and during the test. On a router with several networks, add them one at a time and check how much memory remains for other services.
4. **Check capture loss.** Run `ubus call marmot status` just before and after the transfer with capture running. In the flows module, an increase in `capture_drops` means packets were missed before ipfixprobe could read them. An increase in `dropped` means flow records were lost later. Compare readings from the same capture session, since restarting capture resets the packet drop counter.
5. **Compare the results.** Check whether the flow totals reflect the size of the transfer, allowing time for [flow export](flows.md#getting-started). If the totals look too low despite steady drop counters, check hardware offloading and the [capture interfaces](flows.md#troubleshooting).

If memory is tight, reduce the number of monitored networks. If CPU use is high, try software offloading or a different packet steering setting. Change one setting at a time and repeat the comparison, checking both forwarding and capture. In the evaluation, steering across all cores (`packet_steering` set to `2`) helped the Archer C6 v3 forward more traffic but often reduced forwarding on the Raspberry Pi 4B.

## Test conditions

The mixed workload replayed 14,151 flows from 60 emulated LAN hosts over wired links without NAT. Separate TCP trials used four parallel streams.

The benchmark harness evolved during the evaluation. Its [documentation at revision `45670945`](https://github.com/CESNET/marmot/tree/456709458f4981b08a074ac1f29802987bdc1c37/tests/bench) describes a representative setup, the workloads and their limitations. The [current benchmark harness](../tests/bench/README.md) documents how to run new tests.

[Back to Marmot](../README.md)
