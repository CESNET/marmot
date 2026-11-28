"""Tests how a trial that the generator did not reach is judged: `python3 -m unittest test_pause`."""

import unittest

from test_search import bench_module


def summary(xoff_lan: int = 0, xoff_wan: int = 0) -> dict:
    """The counters of the ports of a trial, igc names the pause frames rx_flow_control_xoff."""
    return {
        "nic": {
            "lan": {"tx_packets": 10, "rx_flow_control_xoff": xoff_lan},
            "wan": {"tx_packets": 10, "rx_flow_control_xoff": xoff_wan},
        }
    }


class ShortfallTest(unittest.TestCase):
    def test_a_level_that_was_reached_is_judged_by_the_loss(self) -> None:
        s = summary(xoff_wan=5)
        self.assertIsNone(bench_module.shortfall(s, 96.0, 100, "Mbit/s", True))
        self.assertFalse(s["generator_limit"])

    def test_without_pause_frames_it_is_the_generator(self) -> None:
        s = summary()
        why = bench_module.shortfall(s, 80.0, 100, "Mbit/s", True)
        self.assertEqual(why, "the generator sent only 80.0 Mbit/s")
        self.assertTrue(s["generator_limit"])

    def test_with_pause_frames_it_is_the_router(self) -> None:
        s = summary(xoff_lan=1200, xoff_wan=300)
        why = bench_module.shortfall(s, 80.0, 100, "Mbit/s", True)
        self.assertIn("the router paused the generator (1500 pause frames)", why)
        self.assertFalse(s["generator_limit"])
        self.assertEqual(s["paused"], 1500)

    def test_without_a_router_the_pause_frames_are_the_generators(self) -> None:
        s = summary(xoff_lan=1200)
        why = bench_module.shortfall(s, 80.0, 100, "Mbit/s", False)
        self.assertEqual(why, "the generator sent only 80.0 Mbit/s")
        self.assertTrue(s["generator_limit"])

    def test_a_port_without_the_counter_counts_none(self) -> None:
        s = {"nic": {"lan": {"tx_packets": 1}, "wan": {"tx_packets": 1}}}
        self.assertEqual(bench_module.paused(s), 0)


if __name__ == "__main__":
    unittest.main()
