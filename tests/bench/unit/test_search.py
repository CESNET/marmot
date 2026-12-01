"""Tests the search of marmot-bench with a fake trial function."""

import argparse
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import unittest
from collections.abc import Callable
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_loader(
    "marmot_bench", importlib.machinery.SourceFileLoader("marmot_bench", HERE + "/../marmot-bench")
)
bench_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench_module)


def search(
    passes: Callable[[int, int], bool],
    start: int = 50,
    ceiling: int = 400,
    quick: bool = False,
    step: int | None = None,
) -> tuple[dict[str, Any], dict[int, list[dict[str, Any]]]]:
    """Runs the search with a trial that passes when `passes(level, repeat)`."""
    bench = bench_module.Bench.__new__(bench_module.Bench)
    bench.args = argparse.Namespace(quick=quick, repeats=1 if quick else 3)
    bench.dut, bench.searches = None, []
    bench.write = lambda: None

    def trial(level: int, repeat: int) -> dict[str, Any]:
        return {"pass": passes(level, repeat), "level": level}

    with contextlib.redirect_stdout(io.StringIO()):
        return bench.search("test", "S0", None, start, ceiling, trial, "level", step)


class SearchTest(unittest.TestCase):
    def assert_confirmed(self, result: dict[str, Any], levels: dict[int, list[Any]]) -> None:
        """The level reported as passed has all its repeats, and they passed."""
        if result["passed"] is not None:
            trials = levels[result["passed"]]
            self.assertEqual(len(trials), 3)
            self.assertTrue(all(s["pass"] for s in trials))

    def test_stable_limit(self) -> None:
        result, levels = search(lambda level, _: level <= 100)
        self.assertEqual(result["failed"], min(lv for lv in levels if lv > 100))
        self.assertEqual(len(levels[result["passed"]]), 3)
        self.assertEqual(len(levels[result["failed"]]), 3)
        self.assert_confirmed(result, levels)

    def test_lower_end_fails_its_repeats(self) -> None:
        # The first trials pass up to 100, the repeats of 100 itself do not.
        result, levels = search(lambda level, repeat: level < 100 or (level == 100 and not repeat))
        self.assertEqual(result["failed"], 100)
        self.assertGreaterEqual(result["passed"], 75)
        self.assertLess(result["passed"], 100)
        self.assert_confirmed(result, levels)

    def test_cascade_over_two_rounds(self) -> None:
        # The first trials pass up to 110. The repeat of 106 and a later one of 100 fail, so the
        # search goes below 106 and then below 100.
        failing = {(106, 1), (100, 2)}
        result, levels = search(
            lambda level, repeat: level <= 110 and (level, repeat) not in failing
        )
        self.assertEqual((result["passed"], result["failed"]), (94, 100))
        self.assert_confirmed(result, levels)
        self.assertEqual(
            sorted(lv for lv, ss in levels.items() if len(ss) > 1), [94, 100, 106, 112]
        )

    def test_bound_of_two_rounds(self) -> None:
        # No level above 20 ever passes a repeat, so the rounds would go on for ever.
        result, levels = search(lambda level, repeat: level <= 20 or not repeat)
        # The edges of the first bracket and those of two more rounds, nothing below them.
        self.assertEqual(sorted(lv for lv, ss in levels.items() if len(ss) > 1), [350, 375, 400])
        self.assertEqual(result["failed"], 350)
        self.assertEqual(len(levels[result["passed"]]), 1)

    def test_nothing_below_the_lower_end_passed(self) -> None:
        # 16 passes, 18 and above fail, and the repeat of 16 fails, so 8 must be tried.
        result, levels = search(
            lambda level, repeat: level <= 16 and (level, repeat) != (16, 1), start=16
        )
        self.assertIn(8, levels)
        self.assertEqual(result["failed"], 16)
        self.assertEqual(result["passed"], 15)
        self.assert_confirmed(result, levels)

    def test_first_level_fails_at_once(self) -> None:
        result, levels = search(lambda _level, _repeat: False)
        self.assertIsNone(result["passed"])
        self.assertEqual(result["failed"], 1)
        # The halving goes down to 1, and only that level is repeated.
        self.assertEqual(sorted(levels), [1, 3, 6, 12, 25, 50])
        self.assertEqual([len(levels[lv]) for lv in sorted(levels)], [3, 1, 1, 1, 1, 1])
        # The level below the start passes.
        result, levels = search(lambda level, _: level <= 30)
        self.assertEqual(min(levels), 25)
        self.assert_confirmed(result, levels)

    def test_quick_has_no_repeats(self) -> None:
        result, levels = search(lambda level, _: level <= 100, quick=True)
        self.assertTrue(all(len(ss) == 1 for ss in levels.values()))
        self.assertEqual(result["passed"], max(lv for lv in levels if lv <= 100))

    def test_linear_step(self) -> None:
        result, levels = search(lambda level, _: level <= 100, start=10, step=10)
        # Every step up to the first failure, nothing bisected.
        self.assertEqual(sorted(levels), list(range(10, 120, 10)))
        self.assertEqual((result["passed"], result["failed"]), (100, 110))
        self.assertEqual(len(levels[110]), 3)
        self.assert_confirmed(result, levels)

    def test_linear_step_lower_end_fails_its_repeats(self) -> None:
        # The repeats of 100 fail, so the level a step below is the one reported as passed.
        result, levels = search(
            lambda level, repeat: level < 100 or (level == 100 and not repeat), start=10, step=10
        )
        self.assertEqual((result["passed"], result["failed"]), (90, 100))
        self.assertTrue(all(lv % 10 == 0 for lv in levels))
        self.assert_confirmed(result, levels)


if __name__ == "__main__":
    unittest.main()
