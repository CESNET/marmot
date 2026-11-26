"""Tests the readers of the capture totals and the identity of a service: `python3 -m unittest`."""

import unittest

import testbed
from test_search import bench_module

STAT = "123 (ipfixprobe) S " + " ".join(str(i) for i in range(1, 19)) + " 4567 0 0"


class ParseTest(unittest.TestCase):
    def test_capture_answers(self) -> None:
        good = '{"packets_read": 5, "dropped": 1}'
        self.assertEqual(testbed.parse_capture(good), {"packets_read": 5, "dropped": 1})
        for bad in (
            "",
            "{}",
            "null",
            "[1]",
            '{"packets_read": 5}',
            '{"packets_read": "5", "dropped": 1}',
            '{"packets_read": 5, "dropped": -1}',
            '{"packets_read": 5, "dropped": true}',
        ):
            self.assertIsNone(testbed.parse_capture(bad), bad)

    def test_identity_is_pid_and_start_time(self) -> None:
        self.assertEqual(testbed.parse_identity(STAT), "123/4567")
        self.assertEqual(testbed.parse_identity("1 (a b) S " + STAT.split(") S ")[1]), "1/4567")
        self.assertIsNone(testbed.parse_identity(""))
        self.assertIsNone(testbed.parse_identity("123 (x) S 1 2"))

    def test_capture_delta(self) -> None:
        before = {"packets_read": 100, "dropped": 1}
        after = {"packets_read": 150, "dropped": 4}
        self.assertEqual(
            bench_module.capture_delta(before, after),
            {"capture_packets_read": 50, "capture_drops": 3},
        )
        empty = {"capture_packets_read": None, "capture_drops": None}
        self.assertEqual(bench_module.capture_delta(None, after), empty)
        self.assertEqual(bench_module.capture_delta(before, None), empty)
        # The totals went back, ipfixprobe started again.
        self.assertEqual(bench_module.capture_delta(after, before), empty)


if __name__ == "__main__":
    unittest.main()
