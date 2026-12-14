# Hardware requirements and performance

A router running Marmot has two jobs to do with the same CPU and memory. It has to forward packets quickly enough to keep up with the internet connection, and it has to collect enough information about those packets to give an accurate picture of the network. On a busy router, one of these jobs can start to suffer well before the other.

The core reads counters and tables that OpenWrt already maintains. The optional [flows plugin](flows.md) also runs ipfixprobe, which examines individual packets. This difference accounts for much of the variation in how well Marmot performs on inexpensive routers.

The measurements below come from four routers running OpenWrt 25.12.5 and a separate two-week deployment. They give a starting point for choosing packages and checking whether your router can keep up with the traffic it normally carries.

## Choosing packages

Marmot targets OpenWrt 25.12 and routers with at least 16 MB of flash and 128 MB of RAM. Even at that size, the complete suite can fit. Whether flow monitoring is practical depends on the processor, the number of networks and the amount and type of traffic at busy times.

| Tested router | RAM | Flash | Suggested use |
| --- | --- | --- | --- |
| GL-MT300N-V2 | 128 MB | 16 MB | Core and LuCI. Flow capture can add noticeable latency under load |
| Archer C6 v3 | 128 MB | 16 MB | Core and LuCI, plus flows on slower connections |
| WR3000H | 256 MB | 128 MB | All packages |
| Raspberry Pi 4B | 4 GB | SD card | All packages across several networks |

The two smallest routers have the same amount of RAM and flash, yet they handle very different workloads. On the single-core GL-MT300N-V2, flow monitoring increased the delay of ping replies under load enough to affect interactive use. The Archer C6 v3 has more processing capacity and can provide useful flow statistics on slower connections.

If keeping up with the internet connection takes priority, start with `marmotd` and LuCI. Device discovery, per-device traffic graphs, router health, alerts and webhooks all work without ipfixprobe. The SNMP and e-mail plugins can also be installed independently of flow monitoring.

## Flash storage

There are two ways to install the same packages. Installing APKs on a running router uses the writable overlay, which OpenWrt also needs for configuration changes, saved data and additional software. Including Marmot in a compressed firmware image reduces its footprint to roughly a third and leaves more of the overlay free.

The table includes dependencies absent from the default OpenWrt 25.12.5 images. Installed sizes come from `apk info -s`. The compressed APK sizes give an estimate of the space the same packages occupy in firmware. The exact size depends on how the image compresses.

| Package group | MIPS installed | MIPS compressed | ARM64 installed | ARM64 compressed |
| --- | ---: | ---: | ---: | ---: |
| Daemon, LuCI and core dependencies | 2,910 KiB | 1,009 KiB | 3,143 KiB | 1,057 KiB |
| Flows, ipfixprobe and dependencies | 1,990 KiB | 791 KiB | 2,397 KiB | 847 KiB |
| SNMP | 97 KiB | 56 KiB | 132 KiB | 62 KiB |
| Email | 113 KiB | 63 KiB | 144 KiB | 68 KiB |
| **Complete suite** | **5.0 MiB** | **1.9 MiB** | **5.7 MiB** | **2.0 MiB** |

For example, the stock image on the 16 MB Archer C6 v3 leaves over 7 MiB for the overlay. A complete APK installation takes about 5.0 MiB, and the default limits allow roughly another 0.5 MiB for inventory and alert snapshots. Marmot fits, but there may be too little space left for other packages.

Before installing APKs, run `df -h /overlay` on your router. Check the available space, allowing room for [saved data](monitoring.md#history-and-storage) and temporary writes. On 16 MB routers, building Marmot into the firmware is generally the better choice.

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

In the router tests, `marmotd` used 4.2-4.9 MiB of resident memory while idle and at most 7.9 MiB under load. The feed's build of ipfixprobe used 13-14 MiB idle and up to 32 MiB under load. These measurements include shared libraries.

The memory cost of flow monitoring depends in part on how the network is divided. Monitoring nine small VLANs requires more memory than monitoring the same devices on a single LAN, since ipfixprobe maintains a separate capture and flow cache for each monitored network.

On a router with 128 MB of RAM, start with one network and check free memory before adding more. Keep the default [blocklist limits](flows.md#list-format-and-limits) on small routers. The downloaded files also use RAM, and loading large updates can briefly delay the daemon.

The effect was particularly apparent in a 14-day deployment on a Raspberry Pi 5 with nine monitored networks, 46 devices and one managed switch. The daemon used 6.1 MiB of resident memory, close to the values observed on the bench, while ipfixprobe used 120.5 MiB.

Despite the number of networks, the average load was only about 3,000 packets per second. The capture processed about 3.2 TB and missed 665 of roughly 3.6 billion packets. The number of networks mattered a great deal for memory use, while the packet rate was comfortably within the capacity of this router.

## Forwarding and capture

A speed test measures how quickly the router forwards traffic. It cannot establish how much of that traffic Marmot observed. The kernel can keep forwarding packets even when ipfixprobe falls behind and the capture buffer fills up. The client may finish a download at the expected speed while the flow statistics account for only part of it.

All rates below are in Mbit/s for mixed traffic, with both directions added together. The first two numeric columns show forwarding capacity with at most 0.1% packet loss. The last column comes from a separate test with offloading disabled and shows the rate at which capture loss stayed around or below 1%. Each column uses the better of the packet steering settings tested for that measurement.

| Router | Stock forwarding without offloading | Forwarding with flows and software offloading | Capture at roughly 1% loss or less without offloading |
| --- | ---: | ---: | ---: |
| GL-MT300N-V2 | 59 | 47 | 17 |
| Archer C6 v3 | 275 | 238 | 74 |
| WR3000H | 450 | 475 | 290 |
| Raspberry Pi 4B | 900 | 800 | 450 |

### What these numbers mean for a 100 Mbit/s connection

The Archer C6 v3 forwarded 238 Mbit/s with flow monitoring and software offloading enabled. That leaves ample forwarding capacity for a 100 Mbit/s download in this workload. In the separate capture test, however, the router kept capture loss near or below 1% only up to about 74 Mbit/s.

The capture test ran without software offloading, so 74 Mbit/s is a useful reference point rather than a fixed limit for every configuration. If your connection regularly runs at 100 Mbit/s, check the [capture counters under load](#checking-the-router-under-load) before relying on the flow totals. A brief peak during a backup may have little effect on a day's statistics, whereas sustained losses during every backup can leave a substantial gap.

### Why a gigabit speed test can give a different result

The WR3000H reached 938 Mbit/s with complete flow statistics for four long TCP streams. With mixed traffic it kept capture loss low up to about 290 Mbit/s. A few large transfers typically carry many bytes in each packet. A workload with smaller packets can require the router to process many more packets every second for the same data rate. Both results describe the same hardware under different conditions.

## Offloading and accuracy

For reliable monitoring, **disable hardware flow offloading and enable software flow offloading** in the OpenWrt firewall settings. Software offloading reduces the work the kernel does for established connections. In the tests, it recovered some of the forwarding capacity lost to packet capture while preserving the accuracy of the byte counts.

Hardware offloading can increase forwarding capacity further by letting dedicated hardware handle established connections. After the first few packets, most traffic on those connections can bypass the capture entirely. The capture buffer may have no drops to report because the packets never reached it.

At 10 Mbit/s of mixed traffic with software offloading or no offloading, device byte counts were within 0.25% of the generated totals and flow byte totals within 0.05%. With hardware offloading selected, flow statistics missed about 99% of bytes on three of the four systems. Even on the Raspberry Pi 4B, that setting let packets bypass capture on the bridge.

The effect on conntrack depends on the driver. On stock OpenWrt 25.12.5, the Archer C6 v3 undercounted bytes and the WR3000H overcounted them. Initial packets can still reveal peers and services, so seeing those entries does not establish that byte totals are accurate.

## Checking the router under load

1. Check CPU and memory in **Services → Marmot → Overview** during typical peak traffic. Compare throughput and latency with and without flow monitoring.
2. Inspect `ubus call marmot status` twice during the same period. Rising `capture_drops` means packets were missed. Rising `dropped` in the flows module indicates lost flow records. See [flow troubleshooting](flows.md#troubleshooting).
3. If memory is tight, reduce the number of monitored networks. If CPU is saturated, check software offloading and test different packet steering settings.
4. Compare both forwarding and capture after each change. Steering across all cores (`packet_steering` set to `2`) helped the Archer C6 v3 forward more traffic but often reduced forwarding on the Raspberry Pi 4B. Higher throughput can also increase capture loss.

## Test conditions

The tests used OpenWrt 25.12.5, Marmot revision `23a54bec` and ipfixprobe 5.8.0 with the feed's patches. Package sizes were measured for `mipsel_24kc` and `aarch64_cortex-a53`. The mixed workload replayed 14,151 flows from 60 emulated LAN hosts over wired links without NAT. Separate TCP trials used four parallel streams. See the [benchmark harness](../tests/bench/README.md) for the setup, workloads and limitations.

[Back to Marmot](../README.md)
