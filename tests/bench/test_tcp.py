"""Tests the tcp test (iperf3) on the host: `python3 -m unittest test_tcp`."""

import argparse
import json
import subprocess
import unittest
from unittest import mock

import testbed
from test_search import bench_module

# What the client of iperf3 3.18 prints with -J, shortened to the keys that the harness reads.
IPERF = {
    "start": {},
    "intervals": [],
    "end": {
        "sum_sent": {"bytes": 3_500_000_000, "bits_per_second": 935_200_000, "retransmits": 12},
        "sum_received": {"bytes": 3_490_000_000, "bits_per_second": 931_400_000},
    },
}


class ParseTest(unittest.TestCase):
    def test_the_receiver_counts(self) -> None:
        result = testbed.parse_iperf(json.dumps(IPERF))
        self.assertEqual(result["tcp_mbps"], 931.4)
        self.assertEqual(result["tcp_retransmits"], 12)
        self.assertIsNone(result["tcp_error"])

    def test_an_error_has_no_rate(self) -> None:
        failed = dict(IPERF, error="unable to connect to server: Connection refused")
        result = testbed.parse_iperf(json.dumps(failed))
        self.assertIsNone(result["tcp_mbps"])
        self.assertIn("Connection refused", result["tcp_error"])

    def test_a_client_that_hangs_fails_the_trial(self) -> None:
        gen = testbed.Generator("lan0", "wan0")
        hang = subprocess.TimeoutExpired(["iperf3"], 90)
        with mock.patch("subprocess.run", side_effect=hang):
            result = gen.tcp(calibrate=False, download=True, streams=4, seconds=30)
        self.assertIsNone(result["tcp_mbps"])
        self.assertEqual(result["tcp_error"], "iperf3 did not end")

    def test_no_json_has_no_rate(self) -> None:
        for text in ("", "iperf3: error", "[1, 2]"):
            self.assertIsNone(testbed.parse_iperf(text)["tcp_mbps"], text)


def trial(state: str, nat: bool, direction: str, mbps: float | None, **extra: object) -> dict:
    return {
        "test": "tcp",
        "state": state,
        "nat": nat,
        "direction": direction,
        "streams": 4,
        "tcp_mbps": mbps,
        "pass": mbps is not None,
        **extra,
    }


class RowsTest(unittest.TestCase):
    def test_one_row_per_state_nat_and_direction(self) -> None:
        trials = [
            trial("S0", False, "upload", 300.0, cpu_busy_pct=20.0),
            trial("S0", False, "upload", 310.0, cpu_busy_pct=22.0),
            trial("S0", False, "upload", 290.0, cpu_busy_pct=24.0),
            trial("S0", True, "upload", 250.0),
            trial("S0", True, "upload", None),
        ]
        rows = bench_module.report_rows({"trials": trials, "searches": []}, "tcp", {})
        self.assertEqual(len(rows), 2)
        routed, nat = rows
        self.assertEqual(
            (routed["tcp_mbps_median"], routed["tcp_mbps_min"], routed["tcp_mbps_max"]),
            (300.0, 290.0, 310.0),
        )
        self.assertEqual(
            (routed["trials"], routed["pass"], routed["cpu_busy_pct"]), (3, True, 22.0)
        )
        self.assertEqual((nat["tcp_mbps_median"], nat["trials"], nat["pass"]), (250.0, 2, False))


class OrderTest(unittest.TestCase):
    def run_test(self, calibrate: bool) -> tuple[list, list]:
        bench = bench_module.Bench.__new__(bench_module.Bench)
        states = ["calibrate"] if calibrate else ["S0", "S1"]
        bench.args = argparse.Namespace(states=states, repeats=2, tcp_streams=4)
        bench.meta = {"present": {"marmot-mod-flows": True}}
        bench.skipped = {}
        bench.gen = mock.Mock()
        bench.dut = None if calibrate else mock.Mock()
        events: list = []
        bench.set_state = lambda state: events.append(("state", state))
        if not calibrate:
            bench.dut.set_masquerade.side_effect = lambda on: events.append(("nat", on))
        trials: list = []
        bench.tcp_trial = lambda *a: trials.append(a)
        with mock.patch.object(bench_module, "stop"):
            bench.test_tcp()
        return events, trials

    def test_routed_then_nat_in_every_state_and_nat_off_at_the_end(self) -> None:
        events, trials = self.run_test(calibrate=False)
        self.assertEqual(
            events,
            [
                ("state", "S0"),
                ("nat", False),
                ("nat", True),
                ("state", "S1"),
                ("nat", False),
                ("nat", True),
                ("nat", False),
            ],
        )
        # 2 states, routed and NAT, upload and download, 2 repeats.
        self.assertEqual(len(trials), 16)
        self.assertEqual(trials[0], ("S0", False, "upload", 0))
        self.assertEqual(trials[-1], ("S1", True, "download", 1))

    def test_the_calibration_has_no_router_and_no_nat(self) -> None:
        events, trials = self.run_test(calibrate=True)
        self.assertEqual(events, [])
        self.assertEqual({t[1] for t in trials}, {False})
        self.assertEqual(len(trials), 4)


if __name__ == "__main__":
    unittest.main()
