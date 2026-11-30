"""Tests the bytes that integrate() takes from the polls of the traffic module."""

import unittest
from typing import Any

from test_search import bench_module


def poll(*series: tuple[str, int, float]) -> dict[str, Any]:
    return {"dump": {"series": [{"id": i, "time": t, "last": r} for i, t, r in series]}}


class IntegrateTest(unittest.TestCase):
    def test_rate_counts_since_the_dump_before(self) -> None:
        polls = [poll(("aa/tx", 100, 0.0)), poll(("aa/tx", 160, 2.0)), poll(("aa/tx", 220, 3.0))]
        self.assertEqual(bench_module.integrate(polls, 100), {"aa": [300.0, 0]})

    def test_one_dump_a_second_apart_is_one_dump(self) -> None:
        # One series of the dump at 160 shows 159, as marmotd rounds its wall time.
        polls = [
            poll(("aa/tx", 100, 0.0), ("bb/rx", 100, 0.0)),
            poll(("aa/tx", 159, 2.0), ("bb/rx", 160, 1.0)),
            poll(("aa/tx", 160, 2.0), ("bb/rx", 160, 1.0)),
        ]
        self.assertEqual(bench_module.integrate(polls, 100), {"aa": [118.0, 0], "bb": [0, 59.0]})


if __name__ == "__main__":
    unittest.main()
