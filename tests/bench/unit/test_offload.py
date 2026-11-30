"""Tests the flow offloading of the states on the host."""

import argparse
import contextlib
import io
import json
import re
import subprocess
import tempfile
import unittest
from unittest import mock

import testbed
from test_search import bench_module

# As OpenWrt 25.12 prints them on an Archer C6 v3.
HW_TABLE = """table inet fw4 {
	flowtable ft {
		hook ingress priority filter
		devices = { "lan1", "lan2", "lan3", "lan4", "wan" }
		flags offload
		counter
	}
}
"""
SW_TABLE = """table inet fw4 {
	flowtable ft {
		hook ingress priority filter
		devices = { "br-lan", "wan" }
		counter
	}
}
"""


class FakeDut(testbed.Dut):
    """A router that keeps the two options of fw4 and loads a flowtable as fw4 does, the hardware
    one only when `hw_capable`."""

    def __init__(self, hw_capable: bool = True) -> None:
        super().__init__()
        self.options = {"flow_offloading": "0", "flow_offloading_hw": "0"}
        self.hw_capable, self.reloads = hw_capable, 0

    def run(self, script: str, check: bool = True, timeout: float = 60) -> str:
        del check, timeout  # Nothing runs.
        if script == testbed.OFFLOAD_GET:
            return (
                self.options["flow_offloading"] + "\n" + self.options["flow_offloading_hw"] + "\n"
            )
        if script.startswith("uci set"):
            for name, value in re.findall(r"defaults\[0\]\.(\w+)=(\d)", script):
                self.options[name] = value
            self.reloads += 1
            return ""
        if script == testbed.FLOWTABLE:
            if self.options["flow_offloading"] != "1":
                raise RuntimeError("ssh failed: Error: No such file or directory")
            hw = self.options["flow_offloading_hw"] == "1" and self.hw_capable
            return (HW_TABLE if hw else SW_TABLE) + PORTS
        raise AssertionError(script)


# What FLOWTABLE prints after the flowtable on the Archer: the ports of br-lan and the WAN device.
PORTS = "===\nlan1\nlan2\nlan3\nlan4\n===\nwan\n"


class UnreachableDut(FakeDut):
    """A router that does not answer when the flowtable is read."""

    def run(self, script: str, check: bool = True, timeout: float = 60) -> str:
        if script == testbed.FLOWTABLE:
            raise RuntimeError("ssh failed: Connection timed out")
        return super().run(script, check, timeout)


class FlowtableTest(unittest.TestCase):
    def test_hardware_table_gives_its_devices(self) -> None:
        self.assertEqual(testbed.parse_flowtable(HW_TABLE), ["lan1", "lan2", "lan3", "lan4", "wan"])

    def test_software_or_no_table_is_none(self) -> None:
        self.assertIsNone(testbed.parse_flowtable(SW_TABLE))
        self.assertIsNone(testbed.parse_flowtable(""))
        self.assertIsNone(testbed.parse_flowtable("devices = { }\nflags offload\n"))


@mock.patch("time.sleep", lambda _: None)
class SetOffloadingTest(unittest.TestCase):
    def test_each_mode_sets_both_options(self) -> None:
        dut = FakeDut()
        expected = {"hw": ("1", "1"), "off": ("0", "0"), "sw": ("1", "0")}
        # From hardware to none clears both, as on the way from S0+ to S1.
        for mode in ("hw", "off", "sw", "hw", "sw", "off"):
            result = dut.set_flow_offloading(mode)
            options = (dut.options["flow_offloading"], dut.options["flow_offloading_hw"])
            self.assertEqual(options, expected[mode], mode)
            if mode == "hw":
                self.assertEqual(result, ["lan1", "lan2", "lan3", "lan4", "wan"])
            else:
                self.assertIsNone(result)

    def test_no_reload_when_nothing_changes(self) -> None:
        dut = FakeDut()
        dut.set_flow_offloading("off")
        self.assertEqual(dut.reloads, 0)
        dut.set_flow_offloading("hw")
        dut.set_flow_offloading("hw")
        self.assertEqual(dut.reloads, 1)

    def test_fallback_to_software_is_none(self) -> None:
        self.assertIsNone(FakeDut(hw_capable=False).set_flow_offloading("hw"))

    def test_a_failed_read_raises(self) -> None:
        with self.assertRaises(RuntimeError):
            UnreachableDut().set_flow_offloading("hw")

    def test_a_flowtable_without_a_port_raises(self) -> None:
        table = HW_TABLE.replace('"lan4", ', "")
        with self.assertRaisesRegex(RuntimeError, "lan4"):
            testbed.hw_flowtable(table + PORTS)
        self.assertEqual(testbed.hw_flowtable(HW_TABLE + PORTS)[-1], "wan")
        self.assertIsNone(testbed.hw_flowtable(SW_TABLE + PORTS))

    def test_ports_that_were_not_found_raise(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "br-lan"):
            testbed.hw_flowtable(HW_TABLE + "===\n===\nwan\n")
        with self.assertRaisesRegex(RuntimeError, "WAN"):
            testbed.hw_flowtable(HW_TABLE + "===\nlan1\n===\n")


@mock.patch("time.sleep", lambda _: None)
class StatesTest(unittest.TestCase):
    def bench(self, flows: bool, hw_capable: bool) -> "bench_module.Bench":
        bench = bench_module.Bench.__new__(bench_module.Bench)
        bench.args = argparse.Namespace(states=list(bench_module.ALL_STATES))
        bench.meta = {"present": {"marmot-mod-flows": flows}}
        bench.skipped = {}
        bench.dut = FakeDut(hw_capable)
        return bench

    def states(self, bench: "bench_module.Bench") -> list[str]:
        with contextlib.redirect_stdout(io.StringIO()):
            return bench.states("idle")

    def test_all_states_with_everything(self) -> None:
        bench = self.bench(flows=True, hw_capable=True)
        self.assertEqual(self.states(bench), ["S0", "S0+", "S1", "S2", "S3", "S4"])
        self.assertEqual(bench.skipped, {})

    def test_s0_plus_needs_no_flows_package(self) -> None:
        bench = self.bench(flows=False, hw_capable=True)
        self.assertEqual(self.states(bench), ["S0", "S0+", "S1"])
        for state in ("S2", "S3", "S4"):
            self.assertEqual(bench.skipped[f"idle {state}"], "skipped: package missing")

    def test_hardware_states_skipped_without_hardware_offloading(self) -> None:
        bench = self.bench(flows=True, hw_capable=False)
        self.assertEqual(self.states(bench), ["S0", "S1", "S2", "S3"])
        for state in ("S0+", "S4"):
            self.assertEqual(
                bench.skipped[f"idle {state}"], "skipped: hardware offloading unavailable"
            )
        self.assertFalse(bench.meta["hw_offload"])

    def test_a_failed_probe_is_not_taken_as_unavailable(self) -> None:
        bench = self.bench(flows=True, hw_capable=True)
        bench.dut = UnreachableDut()
        with self.assertRaises(RuntimeError):
            self.states(bench)
        self.assertNotIn("hw_offload", bench.meta)


class AccuracyVerdictTest(unittest.TestCase):
    def summary(self, **changes: object) -> dict:
        s = {
            "replay_exit": 0,
            "traffic_dumps_missed": 0,
            "flows_reads_failed": 0,
            "traffic_missing_pct": 94.0,
            "flows_missing_pct": 99.9,
        }
        return {**s, **changes}

    def test_a_complete_trial_passes_whatever_is_missing(self) -> None:
        ok, why = bench_module.accuracy_verdict(self.summary())
        self.assertTrue(ok)
        self.assertEqual(why, "traffic 94.0 % missing, flows 99.9 % missing")

    def test_an_incomplete_trial_is_not_measured(self) -> None:
        for changes in (
            {"replay_exit": None},
            {"replay_exit": 1},
            {"traffic_dumps_missed": 1},
            {"flows_reads_failed": 60, "flows_missing_pct": None},
        ):
            ok, why = bench_module.accuracy_verdict(self.summary(**changes))
            self.assertFalse(ok, changes)
            self.assertTrue(why.startswith("not measured: "), why)

    def test_s1_has_no_flow_reads(self) -> None:
        ok, _ = bench_module.accuracy_verdict(
            self.summary(flows_reads_failed=None, flows_missing_pct=None)
        )
        self.assertTrue(ok)


class LenientDut(FakeDut):
    """A FakeDut that answers any other script with nothing, for set_state()."""

    def run(self, script: str, check: bool = True, timeout: float = 60) -> str:
        try:
            return super().run(script, check, timeout)
        except AssertionError:
            return ""


@mock.patch("time.sleep", lambda _: None)
class SetStateTest(unittest.TestCase):
    def bench(self, hw_capable: bool) -> "bench_module.Bench":
        bench = bench_module.Bench.__new__(bench_module.Bench)
        bench.meta, bench.dut, bench.gen = {}, LenientDut(hw_capable), mock.Mock()
        return bench

    def test_hardware_state_records_its_flowtable(self) -> None:
        bench = self.bench(hw_capable=True)
        bench.set_state("S0+")
        self.assertEqual(
            bench.meta["hw_flowtable"], {"S0+": ["lan1", "lan2", "lan3", "lan4", "wan"]}
        )
        self.assertEqual(bench.state, "S0+")

    def test_hardware_state_without_hardware_offloading_raises(self) -> None:
        with self.assertRaises(RuntimeError):
            self.bench(hw_capable=False).set_state("S0+")


# Lines of /proc/net/nf_conntrack: a replayed flow in hardware, one offloaded in software, one not
# offloaded, and one of the WAN link that the scan leaves out.
CONNTRACK = """\
ipv4     2 udp      17 29 src=10.0.1.1 dst=198.18.0.5 sport=40000 dport=9000 packets=2 bytes=100 \
src=198.18.0.5 dst=10.0.1.1 sport=9000 dport=40000 packets=2 bytes=100 [HW_OFFLOAD] mark=0 use=3
ipv4     2 tcp      6 300 ESTABLISHED src=10.0.1.2 dst=198.18.0.6 sport=40001 dport=443 packets=3 \
bytes=150 src=198.18.0.6 dst=10.0.1.2 sport=443 dport=40001 packets=1 bytes=50 [OFFLOAD] mark=0 use=2
ipv4     2 udp      17 29 src=10.0.1.3 dst=198.18.0.7 sport=40002 dport=53 packets=1 bytes=60 \
src=198.18.0.7 dst=10.0.1.3 sport=53 dport=40002 packets=1 bytes=40 mark=0 use=2
ipv4     2 udp      17 29 src=198.18.0.2 dst=198.18.0.1 sport=123 dport=123 packets=1 bytes=76 \
src=198.18.0.1 dst=198.18.0.2 sport=123 dport=123 packets=1 bytes=76 mark=0 use=2
"""


class PollDut(testbed.Dut):
    """Answers POLL with a traffic module that has made 3 dumps."""

    def run(self, script: str, check: bool = True, timeout: float = 60) -> str:
        del check, timeout
        assert script == testbed.POLL
        status = {"modules": [{"name": "traffic", "counters": {"dumps_done": 3}}]}
        return "{}\n" + json.dumps(status) + "\n"


class PollTest(unittest.TestCase):
    def test_scan_is_parsed(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".txt") as table:
            table.write(CONNTRACK)
            table.flush()

            class ScanDut(PollDut):
                def run(self, script: str, check: bool = True, timeout: float = 60) -> str:
                    if script != testbed.SCAN:
                        return super().run(script, check, timeout)
                    return subprocess.run(  # Runs on the host.
                        ["sh", "-c", script.replace("/proc/net/nf_conntrack", table.name)],
                        capture_output=True,
                        text=True,
                        check=True,
                    ).stdout

            poll = ScanDut().poll(scan=True)
        self.assertIsNotNone(poll)
        expected = {"flows": 3, "offload_flows": 2, "hw_offload_flows": 1, "bytes": 500}
        self.assertEqual({k: poll[k] for k in expected}, expected)
        self.assertEqual(poll["offload_bytes"], 400)

    def test_slow_scan_keeps_the_dump(self) -> None:
        class SlowScanDut(PollDut):
            def run(self, script: str, check: bool = True, timeout: float = 60) -> str:
                if script == testbed.SCAN:
                    raise subprocess.TimeoutExpired(script, timeout)
                return super().run(script, check, timeout)

        poll = SlowScanDut().poll(scan=True)
        self.assertIsNotNone(poll)
        self.assertEqual(poll["dumps_done"], 3)
        self.assertNotIn("flows", poll)


class RebootDut(LenientDut):
    """A LenientDut that records the offload options at every reboot, marmotd answers at once."""

    def __init__(self) -> None:
        super().__init__()
        self.reboots: list[tuple[str, str]] = []

    def reboot(self) -> None:
        self.reboots.append((self.options["flow_offloading"], self.options["flow_offloading_hw"]))

    def marmot_reset(self, config: str) -> None:
        del config


@mock.patch("time.sleep", lambda _: None)
class TransitionTest(unittest.TestCase):
    def bench(self) -> "bench_module.Bench":
        bench = bench_module.Bench.__new__(bench_module.Bench)
        bench.meta, bench.dut, bench.gen = {}, RebootDut(), mock.Mock()
        bench.hw_loaded = False
        return bench

    def test_leaving_a_hardware_state_reboots_with_the_new_options(self) -> None:
        bench = self.bench()
        bench.set_state("S0+")
        bench.set_state("S1")
        self.assertEqual(bench.dut.reboots, [("0", "0")])
        self.assertFalse(bench.hw_loaded)

    def test_no_reboot_without_hardware_offloading_before(self) -> None:
        bench = self.bench()
        bench.set_state("S0")
        bench.set_state("S1")
        bench.set_state("S0+")
        self.assertEqual(bench.dut.reboots, [])
        self.assertTrue(bench.hw_loaded)

    def test_the_probe_counts_as_hardware_offloading(self) -> None:
        bench = self.bench()
        self.assertTrue(bench.has_hw_offload())
        bench.set_state("S0")
        self.assertEqual(bench.dut.reboots, [("0", "0")])


class DumpTest(unittest.TestCase):
    @staticmethod
    def poll(done: int, *times: int) -> dict:
        return {"dumps_done": done, "dump": {"series": [{"time": t} for t in times]}}

    def test_dumps_before_and_after_the_replay(self) -> None:
        polls = [self.poll(1, 90), self.poll(2, 150), self.poll(3, 210)]
        self.assertEqual(bench_module.missed_dumps(polls, 100, 200), 0)

    def test_polling_that_stopped_before_the_end_is_missed(self) -> None:
        self.assertEqual(bench_module.missed_dumps([self.poll(1, 90)], 100, 200), 1)

    def test_a_poll_after_the_end_with_an_older_dump_is_missed(self) -> None:
        polls = [self.poll(1, 90), self.poll(2, 150), self.poll(2, 150)]
        self.assertEqual(bench_module.missed_dumps(polls, 100, 200), 1)


class NoHardwareDut(FakeDut):
    """A router that fails the test when anything asks it for hardware offloading."""

    def set_flow_offloading(self, mode: str) -> list[str] | None:
        if mode == "hw":
            raise AssertionError("hardware offloading was requested")
        return super().set_flow_offloading(mode)


class EligibleTest(unittest.TestCase):
    def bench(
        self, tests: list[str], states: list[str], flows: bool = True
    ) -> "bench_module.Bench":
        bench = bench_module.Bench.__new__(bench_module.Bench)
        bench.args = argparse.Namespace(tests=tests, states=states)
        bench.meta = {"present": {"marmot-mod-flows": flows}}
        bench.skipped = {}
        bench.dut = NoHardwareDut()
        return bench

    def test_tests_without_states_need_no_probe(self) -> None:
        bench = self.bench(
            ["footprint", "flows", "blocklist", "inventory", "alerts"], ["S0+", "S4"]
        )
        self.assertFalse(bench.needs_hw_offload())

    def test_accuracy_has_no_s0_plus(self) -> None:
        self.assertFalse(self.bench(["accuracy"], ["S0", "S0+"]).needs_hw_offload())
        self.assertTrue(self.bench(["accuracy"], ["S4"]).needs_hw_offload())

    def test_s4_without_the_flows_package_needs_no_probe(self) -> None:
        self.assertFalse(self.bench(["idle"], ["S4"], flows=False).needs_hw_offload())
        self.assertTrue(self.bench(["idle"], ["S0+"], flows=False).needs_hw_offload())

    def test_a_state_test_with_a_hardware_state_needs_it(self) -> None:
        for test in ("idle", "forwarding", "tcp"):
            self.assertTrue(self.bench([test], list(bench_module.ALL_STATES)).needs_hw_offload())

    def test_accuracy_with_s0_plus_only_runs_nothing(self) -> None:
        bench = self.bench(["accuracy"], ["S0+"])
        bench.traffic = mock.Mock(side_effect=AssertionError("traffic was prepared"))
        bench.test_accuracy()
        self.assertNotIn("hw_offload", bench.meta)


class DiscoveryTest(unittest.TestCase):
    def test_a_software_table_needs_the_ports_too(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "br-lan"):
            testbed.hw_flowtable(SW_TABLE + "===\n===\nwan\n")
        with self.assertRaisesRegex(RuntimeError, "WAN"):
            testbed.hw_flowtable(SW_TABLE + "===\nlan1\n===\n")

    def test_output_without_its_parts_raises(self) -> None:
        for text in (SW_TABLE, HW_TABLE, SW_TABLE + "===\nlan1\n"):
            with self.assertRaisesRegex(RuntimeError, "incomplete"):
                testbed.hw_flowtable(text)


if __name__ == "__main__":
    unittest.main()
