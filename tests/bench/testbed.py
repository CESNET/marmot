"""The testbed of marmot-bench: the generator side (addresses, emulated hosts, NTP, the webhook
receiver, replay and counters) and the router under test (over SSH).

Everything runs on the generator as root. The standard library only.
"""

import contextlib
import http.server
import json
import logging
import os
import re
import shlex
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, TypeVar

import traffic

T = TypeVar("T")
log = logging.getLogger("marmot-bench")

SSH = [
    "ssh",
    "-o",
    "StrictHostKeyChecking=no",
    "-o",
    "UserKnownHostsFile=/dev/null",
    "-o",
    "LogLevel=ERROR",
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=5",
]
DEFAULT_IP, BENCH_IP = "192.168.1.1", "10.0.0.1"
GEN_LAN_IP, GEN_WAN_IP, DUT_WAN_IP = "10.0.0.2", "198.18.0.1", "198.18.0.2"
RECEIVER_PORT = 8080
RECEIVER_URL = f"http://{GEN_LAN_IP}:{RECEIVER_PORT}/"  # The webhook receiver, see Receiver.
HERE = os.path.dirname(os.path.abspath(__file__))
HOSTS_NS, PING_NS = "bench-hosts", "bench-ping"
TCP_NS = "bench-tcp"  # The client of iperf3 in the calibration, on the LAN port.
MARMOT_PACKAGES = [
    "marmotd",
    "marmot-mod-flows",
    "marmot-mod-snmp",
    "marmot-mod-email",
    "luci-app-marmot",
    "ipfixprobe",
    "libtrap",
    "libunirec",
]
# The service of procd and its instance for each process that the harness follows. marmotd is the
# only instance of its service, ipfixprobe has one for every profile, Marmot's is `marmot`.
PROCD = {"marmotd": ("marmot", "*"), "ipfixprobe": ("ipfixprobe", "marmot")}
# Prints the stat line of the process that procd runs for an instance of a service (the first one
# for a wildcard), marmotd has short-lived children of the same name that this never finds.
PROCD_STAT = """
pid=$(ubus call service list '{"name":"SERVICE"}' 2>/dev/null |
	jsonfilter -e '@.SERVICE.instances.INSTANCE.pid' | head -n 1)
[ -n "$pid" ] && cat "/proc/$pid/stat" 2>/dev/null
"""
# Prints the totals of the capture of ipfixprobe, on one line.
CAPTURE = "ubus call ipfixprobe.marmot stats 2>/dev/null | tr -d '\\n\\t'"
# Prints the rates of the traffic module and then the status of marmotd, on one line each.
POLL = r"""
ubus call marmot metrics '{"module":"traffic"}' | tr -d '\n\t'
echo
ubus call marmot status | tr -d '\n\t'
echo
"""
# Prints the flowtable of fw4 and the devices that it must have, the ports of br-lan and the WAN
# device, each part after a line ===. A device that netifd calls a VLAN or a bridge is printed as its
# lower devices, like fw4 resolves it (resolve_lower_devices), so a swconfig VLAN like eth0.1 stays
# itself. It fails when the flowtable cannot be read.
FLOWTABLE = """
lower() {
	local l
	case "$(ubus call network.device status "{\\"name\\":\\"$1\\"}" | jsonfilter -e @.devtype)" in
	vlan|bridge)
		for l in /sys/class/net/$1/lower_*; do [ -e "$l" ] && lower "${l##*/lower_}"; done ;;
	*)
		echo "$1" ;;
	esac
}
nft list flowtable inet fw4 ft || exit 1
echo ===
for d in $(ls /sys/class/net/br-lan/brif 2>/dev/null); do lower "$d"; done
echo ===
for d in $(uci -q get network.wan.device); do lower "$d"; done
"""
# Turns the masquerading of the WAN zone on (1) or off (0) and reloads the firewall.
MASQ = """
for z in $(uci show firewall | sed -n "s/^\\(firewall\\.[^.=]*\\)\\.name='wan'$/\\1/p"); do
	[ "$(uci -q get "$z")" = zone ] && uci set "$z.masq=VALUE"
done
uci commit firewall
/etc/init.d/firewall reload
"""
# Prints packet_steering of the network (OpenWrt's default is 1 when it is not set).
STEERING_GET = "uci -q get network.globals.packet_steering || echo unset"
# Sets packet_steering and applies it.
STEERING_SET = (
    "uci set network.globals.packet_steering={}; uci commit network; "
    "/etc/init.d/packet_steering reload"
)
# Prints the flow offloading options of fw4, software and hardware.
OFFLOAD_GET = """
uci -q get firewall.@defaults[0].flow_offloading || echo 0
uci -q get firewall.@defaults[0].flow_offloading_hw || echo 0
"""
# Prints for the flows of the replayed traffic (an address of 198.18.0.0/15 that is not an end of
# the WAN link) in the conntrack table: their number, the number of those that are offloaded
# (`[OFFLOAD]` or `[HW_OFFLOAD]`), the number of those that the driver took into hardware
# (`[HW_OFFLOAD]`), and the bytes of all and of the offloaded ones. It reads the whole table, which
# costs the router CPU.
SCAN = r"""
awk '
function replayed(a) { return a ~ /^198\.1[89]\./ && a != "198.18.0.1" && a != "198.18.0.2" }
{
	hit = 0
	size = 0
	for (i = 1; i <= NF; i++) {
		if ($i ~ /^(src|dst)=/ && replayed(substr($i, 5))) hit = 1
		else if ($i ~ /^bytes=/) size += substr($i, 7)
	}
	if (!hit) next
	n++
	all += size
	if ($0 ~ /\[(HW_)?OFFLOAD\]/) {
		off++
		offsize += size
	}
	if ($0 ~ /\[HW_OFFLOAD\]/) hw++
}
END { printf "%.0f %.0f %.0f %.0f %.0f\n", n, off, hw, all, offsize }
' /proc/net/nf_conntrack
"""


def parse_iperf(text: str) -> dict[str, Any]:
    """Returns the Mbit/s that the receiver got and the retransmissions of the sender from the JSON of
    an iperf3 client, None with the error when the test failed."""
    try:
        data = json.loads(text)
    except ValueError:
        return {"tcp_mbps": None, "tcp_retransmits": None, "tcp_error": "no JSON from iperf3"}
    end = data.get("end", {}) if isinstance(data, dict) else {}
    received = end.get("sum_received", {}).get("bits_per_second")
    return {
        "tcp_mbps": round(received / 1e6, 1) if received and not data.get("error") else None,
        "tcp_retransmits": end.get("sum_sent", {}).get("retransmits"),
        "tcp_error": data.get("error") if isinstance(data, dict) else "malformed JSON",
    }


def parse_flowtable(text: str) -> list[str] | None:
    """Returns the devices of a flowtable as `nft list flowtable` prints it, None when it is not
    offloaded to hardware (no `flags offload`) or has no devices."""
    devices = re.search(r"devices = \{([^}]*)\}", text)
    if not devices or not re.search(r"^\s*flags\b.*\boffload\b", text, re.MULTILINE):
        return None
    names = [d.strip().strip('"') for d in devices.group(1).split(",") if d.strip()]
    return names or None


def hw_flowtable(text: str) -> list[str] | None:
    """Returns the devices of the flowtable of fw4 from the output of FLOWTABLE, None when fw4 fell
    back to software. Raises when the flowtable leaves out a port of br-lan or the WAN device, through
    which the traffic of the benchmark comes in."""
    parts = text.split("===\n")
    if len(parts) != 3:
        raise RuntimeError("the output of the flowtable and the ports is incomplete")
    table, lan, wan = parts
    # The ports are checked before the table, a broken discovery is no fallback to software.
    if not lan.split():
        raise RuntimeError("found no port of br-lan")
    if not wan.split():
        raise RuntimeError("found no WAN device")
    devices = parse_flowtable(table)
    if devices is None:
        return None
    missing = sorted(set(lan.split() + wan.split()) - set(devices))
    if missing:
        raise RuntimeError(f"the flowtable leaves out {', '.join(missing)}")
    return devices


def stat_script(name: str) -> str:
    """Returns the script that prints the stat line of the process of a service."""
    service, instance = PROCD[name]
    return PROCD_STAT.replace("SERVICE", service).replace("INSTANCE", instance)


def parse_identity(stat: str) -> str | None:
    """Returns the pid and the start time of a stat line, None when the line is not one."""
    try:
        return f"{stat.split(maxsplit=1)[0]}/{stat.rsplit(')', 1)[1].split()[19]}"
    except IndexError:
        return None


def parse_capture(text: str) -> dict[str, int] | None:
    """Returns the totals of the capture from the answer of ipfixprobe, None when it is not valid."""
    try:
        totals = json.loads(text)
        out = {key: totals[key] for key in ("packets_read", "dropped")}
    except (ValueError, KeyError, TypeError):
        return None
    valid = all(type(v) is int and v >= 0 for v in out.values())
    return out if valid else None


def run(
    *cmd: str, check: bool = True, stdin: str | None = None, timeout: float | None = None
) -> str:
    """Runs a command and returns its output, also when it failed and `check` is off."""
    done = subprocess.run(
        cmd, input=stdin, capture_output=True, text=True, timeout=timeout, check=False
    )
    if check and done.returncode:
        raise RuntimeError("{} failed: {}".format(" ".join(cmd[:4]), done.stderr.strip()))
    return done.stdout


def shell(script: str, check: bool = True) -> str:
    return run("sh", "-c", script, check=check)


def wait_until(check: Callable[[], T], limit: float, interval: float, what: str) -> T | None:
    """Calls `check` every `interval` seconds until it returns a true value, which it returns, or
    the limit has passed, then None. No call starts after the limit. When the first call does not
    succeed, it logs `what` it waits for."""
    end = time.time() + limit
    if result := check():
        return result
    log.info("waiting up to %d s for %s", limit, what)
    while True:
        time.sleep(interval)
        if time.time() >= end:
            return None
        if result := check():
            return result


class Receiver:
    """The webhook receiver, it records the time and the JSON of every POST and answers 204.

    It also serves the blocklists that a test puts in `lists` (name to bytes) at /lists/<name>, and
    records the time and the name of every request that it answered in `served`.
    """

    def __init__(self) -> None:
        self.messages: list[tuple[float, Any]] = []
        self.lists: dict[str, bytes] = {}
        self.served: list[tuple[float, str]] = []
        messages, lists, served = self.messages, self.lists, self.served

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                name = self.path.removeprefix("/lists/")
                body = lists.get(name) if self.path.startswith("/lists/") else None
                if body is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                served.append((time.time(), name))

            def do_POST(self) -> None:
                body = b""
                if self.headers.get("Transfer-Encoding") == "chunked":
                    size = int(self.rfile.readline().split(b";")[0], 16)
                    while size:
                        body += self.rfile.read(size)
                        self.rfile.readline()
                        size = int(self.rfile.readline().split(b";")[0], 16)
                    self.rfile.readline()
                else:
                    body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                try:
                    messages.append((time.time(), json.loads(body)))
                except ValueError:
                    messages.append((time.time(), None))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer((GEN_LAN_IP, RECEIVER_PORT), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Dut:
    """The router under test, reached over SSH."""

    def __init__(self, host: str = DEFAULT_IP, port: str | None = None) -> None:
        self.host = host
        self.port = port  # The port of the generator cabled to its LAN, for the link in errors.

    def run(self, script: str, check: bool = True, timeout: float = 60) -> str:
        return run(*SSH, "root@" + self.host, script, check=check, timeout=timeout)

    def ubus(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """Calls a method of marmotd over ubus, returns its answer or None when it did not answer."""
        script = f"ubus call marmot {method}"
        if params is not None:
            script += " " + shlex.quote(json.dumps(params))
        try:
            return json.loads(self.run(script, timeout=30))
        except (RuntimeError, ValueError, subprocess.TimeoutExpired):
            return None

    def status(self, tries: int = 3) -> dict[str, Any] | None:
        """Returns the status of marmotd, None when it does not answer."""
        for _ in range(tries):
            status = self.ubus("status")
            if status:
                return status
            time.sleep(1)
        return None

    def identity(self, name: str, tries: int = 3) -> str | None:
        """Returns the pid and start time of a service, which tell a restart, None if it is not running."""
        for _ in range(tries):
            with contextlib.suppress(subprocess.TimeoutExpired):
                if identity := parse_identity(self.run(stat_script(name), check=False, timeout=30)):
                    return identity
            time.sleep(1)
        return None

    def snapshot(self, services: list[str], capture: bool, tries: int = 3) -> dict[str, Any]:
        """Reads the identity of the services (see identity()), the status of marmotd and with
        `capture` the totals of the capture of ipfixprobe, in one command. What could not be read
        is None."""
        script = "".join(f'echo "id {n} $({stat_script(n)})"\n' for n in services)
        script += "echo \"status $(ubus call marmot status 2>/dev/null | tr -d '\\n\\t')\"\n"
        if capture:
            script += f'echo "capture $({CAPTURE})"\n'
        out: dict[str, Any] = {}
        for _ in range(tries):
            out = {"identity": {}, "status": None, "capture": None}
            with contextlib.suppress(subprocess.TimeoutExpired, RuntimeError):
                for line in self.run(script, check=False, timeout=60).splitlines():
                    tag, _, rest = line.partition(" ")
                    if tag == "id":
                        name, _, stat = rest.partition(" ")
                        out["identity"][name] = parse_identity(stat)
                    elif tag == "status":
                        with contextlib.suppress(ValueError):
                            out["status"] = json.loads(rest)
                    elif tag == "capture":
                        out["capture"] = parse_capture(rest)
            # The capture may be missing on its own, the others are there when the services run.
            if out["status"] and all(out["identity"].get(n) for n in services):
                break
            time.sleep(1)
        return out

    def capture(self) -> dict[str, int] | None:
        """Returns the totals of the capture of ipfixprobe, None when it does not answer."""
        with contextlib.suppress(subprocess.TimeoutExpired, RuntimeError):
            return parse_capture(self.run(CAPTURE, check=False, timeout=30))
        return None

    def mac(self, host: str) -> str:
        """Returns the MAC address of br-lan of the router at `host`, empty when none answers."""
        with contextlib.suppress(subprocess.TimeoutExpired):
            script = "cat /sys/class/net/br-lan/address"
            return run(*SSH, "root@" + host, script, check=False, timeout=30).strip().lower()
        return ""

    def poll(self, scan: bool) -> dict[str, Any] | None:
        """Reads the rates of the traffic module (POLL), None if it failed, and with `scan` the replayed
        flows (SCAN) in a call of its own, so that a slow scan does not lose the dump. The poll lacks
        them when the scan failed."""
        try:
            lines = self.run(POLL, timeout=30).splitlines()
            modules = {m["name"]: m["counters"] for m in json.loads(lines[1])["modules"]}
            poll = {
                "epoch": round(time.time(), 1),
                "dump": json.loads(lines[0]),
                "dumps_done": modules["traffic"]["dumps_done"],
            }
        except (RuntimeError, ValueError, IndexError, KeyError, subprocess.TimeoutExpired):
            return None
        if scan:
            keys = ("flows", "offload_flows", "hw_offload_flows", "bytes", "offload_bytes")
            with contextlib.suppress(RuntimeError, ValueError, subprocess.TimeoutExpired):
                out = self.run(SCAN, timeout=30).split()
                poll.update(dict(zip(keys, (int(x) for x in out), strict=True)))
        return poll

    def put(self, path: str, text: str, mode: str = "0644") -> None:
        run(*SSH, "root@" + self.host, f"cat > {path} && chmod {mode} {path}", stdin=text)

    def alive(self, host: str | None = None, script: str = "true") -> bool:
        done = subprocess.run(
            [*SSH, "root@" + (host or self.host), script], capture_output=True, check=False
        )
        return done.returncode == 0

    def link_changes(self) -> int:
        """Returns how often the link of the port changed since the generator booted, 0 without a
        port."""
        if not self.port:
            return 0
        return int(Path(f"/sys/class/net/{self.port}/carrier_changes").read_text())

    def link_note(self, since: int) -> str:
        """Returns the link of the port and how often it changed after `since`, for an error."""
        if not self.port:
            return ""
        try:
            up = Path(f"/sys/class/net/{self.port}/carrier").read_text().strip() == "1"
        except OSError:  # The port is down.
            up = False
        changes = self.link_changes() - since
        state = "has a link" if up else "has no link"
        return f" ({self.port} {state}, it changed {changes} times while waiting)"

    def wait_for(self, check: Callable[[], T], limit: float, interval: float, what: str) -> T:
        """wait_until() for the router, raises with the state of the link when the limit passed."""
        before = self.link_changes()
        result = wait_until(check, limit, interval, what)
        if not result:
            raise RuntimeError(
                f"gave up waiting for {what} after {limit:.0f} s{self.link_note(before)}"
            )
        return result

    def wait_answer(self, host: str, seconds: float = 180) -> None:
        """Waits until the router answers over SSH at `host` and uses that address."""
        self.wait_for(lambda: self.alive(host), seconds, 2, f"the router to answer at {host}")
        self.host = host

    def has(self, package: str) -> bool:
        return self.run("apk info -e " + package + " 2>/dev/null", check=False).strip() != ""

    def meta(self) -> dict[str, Any]:
        """Returns the facts of the router that the results are read with."""
        packages = {p: self.has(p) for p in MARMOT_PACKAGES}
        wan = self.run("uci -q get network.wan.device || echo wan").strip()
        return {
            "board": self.run("cat /tmp/sysinfo/board_name").strip(),
            "release": self.run("cat /etc/openwrt_release").strip(),
            "packages": self.run(
                "apk list -I 2>/dev/null | grep -E '^(marmot|luci-app-marmot|ipfixprobe|libtrap|libunirec)'"
            )
            .strip()
            .splitlines(),
            "installed_size": {
                p: self.run(f"apk info -s {p} 2>/dev/null | sed -n 2p").strip()
                for p, yes in packages.items()
                if yes
            },
            "df": self.run("df /overlay /rom").strip().splitlines(),
            "mem_total_kb": int(
                self.run("sed -n 's/^MemTotal: *\\([0-9]*\\).*/\\1/p' /proc/meminfo")
            ),
            "nf_conntrack_max": int(self.run("cat /proc/sys/net/netfilter/nf_conntrack_max")),
            "nf_conntrack_udp_timeout": int(
                self.run("cat /proc/sys/net/netfilter/nf_conntrack_udp_timeout")
            ),
            "neigh_gc_thresh3": int(self.run("cat /proc/sys/net/ipv4/neigh/default/gc_thresh3")),
            "cpus": int(self.run("grep -c ^processor /proc/cpuinfo")),
            # Where the received packets are handled, it decides the backlog drops of S0+ and S4.
            "packet_steering": self.run(STEERING_GET).strip(),
            "netdev_max_backlog": int(self.run("cat /proc/sys/net/core/netdev_max_backlog")),
            "present": packages,
            "lan_mac": self.run("cat /sys/class/net/br-lan/address").strip(),
            "wan_mac": self.run(f"cat /sys/class/net/{wan}/address").strip(),
        }

    def configure_network(self) -> None:
        """Gives the router the benchmark addressing, from the default configuration.

        ft-generator does not scale the window of its TCP, and a side often sends more than the
        window without an answer, so conntrack would take half of the mix as invalid. It must
        not check the windows."""
        self.run("""
uci -q delete network.lan.ipaddr
uci add_list network.lan.ipaddr='10.0.0.1/16'
uci set network.wan.proto='static'
uci -q delete network.wan.ipaddr
uci add_list network.wan.ipaddr='198.18.0.2/30'
uci set network.wan.gateway='198.18.0.1'
uci -q delete network.wan6
for z in $(uci show firewall | sed -n "s/^\\(firewall\\.[^.=]*\\)\\.name='wan'$/\\1/p"); do
	[ "$(uci -q get "$z")" = zone ] && uci set "$z.masq=0"
done
uci add firewall forwarding >/dev/null
uci set firewall.@forwarding[-1].src='wan'
uci set firewall.@forwarding[-1].dest='lan'
uci -q delete system.ntp.server
uci add_list system.ntp.server='10.0.0.2'
uci commit
echo net.netfilter.nf_conntrack_tcp_be_liberal=1 > /etc/sysctl.d/90-marmot-bench.conf
sysctl -qp /etc/sysctl.d/90-marmot-bench.conf
cat > /tmp/bench-apply.sh <<'EOF'
#!/bin/sh
sleep 1
/etc/init.d/network reload
/etc/init.d/firewall reload
/etc/init.d/sysntpd restart
EOF
chmod +x /tmp/bench-apply.sh
start-stop-daemon -S -b -x /tmp/bench-apply.sh
""")

    def start_sampler(self, pids: dict[str, str]) -> None:
        """Starts the sampler, which follows the processes `pids` (name to pid) of the services."""
        sampler = Path(HERE, "dut-sampler.sh").read_text()
        self.put("/tmp/dut-sampler.sh", sampler, "0755")
        targets = " ".join(f"{name}={pid}" for name, pid in pids.items())
        self.run(
            "killall dut-sampler.sh 2>/dev/null; rm -f /tmp/bench-samples.txt; "
            f"start-stop-daemon -S -b -x /tmp/dut-sampler.sh -- {targets}"
        )

    def stop_sampler(self) -> str:
        return self.run(
            "killall dut-sampler.sh 2>/dev/null; cat /tmp/bench-samples.txt; rm -f /tmp/bench-samples.txt",
            check=False,
            timeout=120,
        )

    def set_flow_offloading(self, mode: str) -> list[str] | None:
        """Sets the flow offloading of fw4, "off", "sw" or "hw" (fw4 takes hardware offloading only
        with software offloading on). With "hw" it returns the devices of the flowtable that the
        firewall loaded, None when that has no `flags offload` (fw4 fell back to software)."""
        wanted = [str(int(mode != "off")), str(int(mode == "hw"))]
        if self.run(OFFLOAD_GET).split() != wanted:
            log.info("setting the flow offloading of the firewall to %s", mode)
            self.run(
                f"uci set firewall.@defaults[0].flow_offloading={wanted[0]}; "
                f"uci set firewall.@defaults[0].flow_offloading_hw={wanted[1]}; "
                "uci commit firewall; /etc/init.d/firewall reload"
            )
            time.sleep(5)
        if mode != "hw":
            return None
        return hw_flowtable(self.run(FLOWTABLE))

    def set_masquerade(self, on: bool) -> None:
        """Turns NAT of the WAN zone on or off, the benchmark has it off."""
        self.run(MASQ.replace("VALUE", str(int(on))))
        time.sleep(5)

    def marmot_reset(self, config: str) -> None:
        """Stops marmotd, forgets its state, writes the config and starts it again."""
        self.stop_marmot()
        self.run("rm -rf /etc/marmot")
        self.put("/etc/config/marmot", config, "0600")
        self.run("/etc/init.d/marmot enable; /etc/init.d/marmot start")
        self.wait_status()

    def stop_marmot(self) -> None:
        """Stops marmotd and waits until it has saved its state and exited."""
        self.run("/etc/init.d/marmot stop; while pidof marmotd >/dev/null; do sleep 1; done")

    def wait_status(self, seconds: float = 60) -> dict[str, Any]:
        """Returns the status of marmotd, raises when it does not answer within `seconds`."""
        return self.wait_for(lambda: self.status(1), seconds, 0, "marmotd to answer")

    def wait_synced(self, seconds: float = 240) -> None:
        """Waits for the marker that the NTP hotplug script makes, which marmotd reads as `synced`."""
        self.wait_for(
            lambda: self.alive(script="test -e /var/run/marmot/time-synced"),
            seconds,
            3,
            "the clock of the router to sync with the generator",
        )

    def flush_conntrack(self) -> None:
        self.run("echo f > /proc/net/nf_conntrack", check=False)

    def reboot(self) -> None:
        """Reboots the router and waits until it answers after a new boot with its clock synced."""
        log.info("rebooting the router")
        boot_id = self.run("cat /proc/sys/kernel/random/boot_id").strip()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.run("reboot", check=False, timeout=20)

        def booted() -> bool:
            with contextlib.suppress(
                subprocess.TimeoutExpired
            ):  # A router that goes down may hang.
                now = self.run("cat /proc/sys/kernel/random/boot_id", check=False, timeout=15)
                return bool(now.strip()) and now.strip() != boot_id
            return False

        self.wait_for(booted, 300, 3, "the router to boot again")
        self.wait_synced()


class Generator:
    """The two ports of the generator, its addresses and the emulated hosts."""

    def __init__(self, lan: str, wan: str) -> None:
        self.lan, self.wan = lan, wan
        self.nhosts = 0

    def mac(self, ifname: str) -> str:
        return Path(f"/sys/class/net/{ifname}/address").read_text().strip()

    def speed(self) -> int:
        return min(int(Path(f"/sys/class/net/{i}/speed").read_text()) for i in (self.lan, self.wan))

    def tx_packets(self) -> int:
        """Returns the packets that both ports sent, without the slower counters of nic()."""
        return sum(
            int(Path(f"/sys/class/net/{i}/statistics/tx_packets").read_text())
            for i in (self.lan, self.wan)
        )

    def nic(self) -> dict[str, dict[str, int]]:
        """Returns the counters of both ports, with the drop counters of the driver."""
        out: dict[str, dict[str, int]] = {}
        for port, ifname in (("lan", self.lan), ("wan", self.wan)):
            base = f"/sys/class/net/{ifname}/statistics/"
            out[port] = {
                n: int(Path(base + n).read_text())
                for n in os.listdir(base)
                if n
                in (
                    "rx_packets",
                    "tx_packets",
                    "rx_bytes",
                    "tx_bytes",
                    "rx_dropped",
                    "rx_missed_errors",
                    "rx_errors",
                )
            }
            for line in run("ethtool", "-S", ifname, check=False).splitlines():
                name, _, value = line.strip().partition(": ")
                # The pause frames that the port received tell that the other end held it back.
                if re.search("miss|drop|flow_control_xoff", name) and value.isdigit():
                    out[port][name] = int(value)
        return out

    def teardown(self) -> None:
        shell(
            "[ -f /run/chrony/marmot-bench.pid ] && kill $(cat /run/chrony/marmot-bench.pid); rm -f /run/chrony/marmot-bench.pid",
            check=False,
        )
        for ns in (HOSTS_NS, PING_NS, TCP_NS):
            run("ip", "netns", "del", ns, check=False)
        Path("/etc/chrony/marmot-bench.conf").unlink(missing_ok=True)
        self.nhosts = 0

    def plumb(self, mode: str) -> None:
        """Sets the addresses of the ports for `default` (192.168.1.2/24 for the first contact), `bench`
        (the benchmark addressing) or `bare` (no addresses, for the calibration)."""
        self.teardown()
        shell("sysctl -qw net.ipv4.ip_forward=0")
        for ifname in (self.lan, self.wan):
            promisc = "off" if mode == "default" else "on"
            shell(
                f"ip addr flush dev {ifname}; ip link set {ifname} up promisc {promisc}; "
                f"sysctl -qw net.ipv4.conf.{ifname}.arp_ignore={int(mode != 'default')}"
            )
        if mode == "default":
            shell("ip addr add 192.168.1.2/24 dev " + self.lan)
        elif mode == "bench":
            shell(
                f"ip addr add {GEN_LAN_IP}/32 dev {self.lan}; ip route add {BENCH_IP}/32 dev {self.lan}; ip addr add {GEN_WAN_IP}/30 dev {self.wan}; ip route add 10.0.0.0/16 via {DUT_WAN_IP}"
            )

    def start_ntp(self) -> None:
        os.makedirs("/run/chrony", exist_ok=True)
        Path("/etc/chrony/marmot-bench.conf").write_text(
            f"cmdport 0\npidfile /run/chrony/marmot-bench.pid\nbindaddress {GEN_LAN_IP}\n"
            "allow 10.0.0.0/16\nlocal stratum 8\n"
        )
        run("chronyd", "-u", "root", "-f", "/etc/chrony/marmot-bench.conf")

    def namespace(self, name: str) -> None:
        run("ip", "netns", "add", name)
        run(
            "ip",
            "netns",
            "exec",
            name,
            "sysctl",
            "-qw",
            "net.ipv6.conf.all.disable_ipv6=1",
            "net.ipv6.conf.default.disable_ipv6=1",
            "net.ipv4.conf.all.arp_ignore=1",
            "net.ipv4.conf.default.arp_ignore=1",
        )

    def start_hosts(self) -> None:
        """Makes the namespaces: the emulated hosts (which drop what they receive) and the one of the ping."""
        self.namespace(HOSTS_NS)
        run(
            "ip",
            "netns",
            "exec",
            HOSTS_NS,
            "nft",
            "-f",
            "-",
            stdin=(
                "table inet bench { chain input { type filter hook input priority 0; policy drop; icmp type echo-reply accept; }; }\n"
            ),
        )
        self.namespace(PING_NS)
        batch = f"link add link {self.lan} name p0 address 02:00:0a:00:00:0a netns {PING_NS} type macvlan mode private\n"
        run("ip", "-batch", "-", stdin=batch)
        run(
            "ip",
            "-n",
            PING_NS,
            "-batch",
            "-",
            stdin="addr add 10.0.0.10/16 dev p0\nlink set p0 up\nroute add default via 10.0.0.1\n",
        )

    def ensure_hosts(self, count: int) -> None:
        """Makes the emulated hosts up to `count` (macvlans on the LAN port, h0, h1, ...)."""
        outer, inner = [], []
        for i in range(self.nhosts, count):
            outer.append(
                f"link add link {self.lan} name h{i} address {traffic.host_mac(i)} "
                f"netns {HOSTS_NS} type macvlan mode private"
            )
            inner.append(f"addr add {traffic.host_ip(i)}/16 dev h{i}\nlink set h{i} up")
        if outer:
            run("ip", "-batch", "-", stdin="\n".join(outer) + "\n")
            run("ip", "-n", HOSTS_NS, "-batch", "-", stdin="\n".join(inner) + "\n")
            self.nhosts = count

    def speak(self, hosts: Iterable[int], batch: int = 100) -> None:
        """Makes the hosts send a ping to the router, so that it learns them (in parallel batches)."""
        hosts = list(hosts)
        lines = [
            " ".join(
                f"ping -c1 -W1 -I h{h} {BENCH_IP} >/dev/null 2>&1 &" for h in hosts[i : i + batch]
            )
            + " wait"
            for i in range(0, len(hosts), batch)
        ]
        run("ip", "netns", "exec", HOSTS_NS, "sh", "-c", "\n".join(lines))

    def speak_ping(self) -> None:
        """Makes the host of the ping known to the router, so that it is no new device during a trial."""
        run("ip", "netns", "exec", PING_NS, "ping", "-c1", "-W1", BENCH_IP, check=False)

    def start_tcp_server(self, calibrate: bool) -> subprocess.Popen:
        """Starts the server of iperf3 at the address of the WAN port. The client is the host of the
        ping, in the calibration a namespace of its own on the LAN port, cabled to the WAN port."""
        if calibrate:
            shell(f"ip addr add {GEN_WAN_IP}/30 dev {self.wan}")
            self.namespace(TCP_NS)
            run(
                "ip",
                "-batch",
                "-",
                stdin=f"link add link {self.lan} name t0 netns {TCP_NS} type macvlan mode private\n",
            )
            run(
                "ip",
                "-n",
                TCP_NS,
                "-batch",
                "-",
                stdin=f"addr add {DUT_WAN_IP}/30 dev t0\nlink set t0 up\n",
            )
        server = subprocess.Popen(
            ["iperf3", "-s", "-B", GEN_WAN_IP],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1)
        return server

    def tcp(self, calibrate: bool, download: bool, streams: int, seconds: int) -> dict[str, Any]:
        """Runs iperf3 for `seconds` (after 2 s that are left out) with `streams` TCP streams, the
        client uploads or with `download` downloads, and returns what the receiver got."""
        cmd = ["ip", "netns", "exec", TCP_NS if calibrate else PING_NS]
        cmd += ["iperf3", "-c", GEN_WAN_IP, "-J", "-t", str(seconds), "-O", "2", "-P", str(streams)]
        try:
            done = subprocess.run(
                [*cmd, *(["-R"] if download else [])],
                capture_output=True,
                text=True,
                timeout=seconds + 60,
                check=False,
            )
        except subprocess.TimeoutExpired:
            # A failed trial, not the end of the run (subprocess.run kills the client).
            return {"tcp_mbps": None, "tcp_retransmits": None, "tcp_error": "iperf3 did not end"}
        return parse_iperf(done.stdout)

    def start_ping(self, path: str) -> subprocess.Popen:
        with Path(path).open("w") as out:
            return subprocess.Popen(
                ["ip", "netns", "exec", PING_NS, "ping", "-i", "0.1", GEN_WAN_IP],
                stdout=out,
                stderr=out,
            )

    def replay(self, pcap: str, rate: list[str], loops: int) -> subprocess.Popen:
        """Starts ft-replay, `rate` is ["-M", "<mbps>"] or ["-p", "<pps>"], `loops` 0 means forever."""
        return subprocess.Popen(
            [
                "ft-replay",
                "-i",
                pcap,
                "-o",
                f"raw:ifc={self.lan}#{self.wan}",
                "-l",
                str(loops),
                "-n",
                *rate,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def stop(proc: subprocess.Popen) -> None:
    """Stops a process with SIGINT, then SIGTERM, then SIGKILL, until it exits."""
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
        if proc.poll() is not None:
            return
        proc.send_signal(sig)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)
