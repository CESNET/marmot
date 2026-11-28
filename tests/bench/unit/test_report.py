"""Tests the report and the checks that need no router."""

import argparse
import contextlib
import csv
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from test_search import bench_module


def status(drops: int, opened: int) -> dict[str, Any]:
    return {
        "counters": {"devices": 3},
        "modules": [
            {
                "name": "flows",
                "counters": {"capture_drops": drops, "alerts_seen": 1},
                "message": "",
            },
            {"name": "alerts", "counters": {"opened": opened}, "message": ""},
        ],
        "channels": [],
    }


def trial(level: int, passes: list[bool], seconds: float) -> list[dict[str, Any]]:
    return [
        {
            "test": "forwarding",
            "state": "S0",
            "profile": "mix",
            "level": level,
            "repeat": i,
            "pass": ok,
            "seconds": seconds + i / 10,
        }
        for i, ok in enumerate(passes)
    ]


def search(levels: dict[int, list[bool]], passed: int | None, failed: int | None) -> dict[str, Any]:
    return {
        "test": "forwarding",
        "state": "S0",
        "profile": "mix",
        "metric": "forwarded_mbps",
        "passed": passed,
        "failed": failed,
        "lower_bound": False,
        "levels": {str(lv): {"pass": v} for lv, v in levels.items()},
    }


def report(
    searches: list[dict[str, Any]],
    trials: list[dict[str, Any]],
    repeats: int = 3,
    skipped: dict[str, str] | None = None,
    test: str = "forwarding",
    meta: dict[str, Any] | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """Runs `marmot-bench report` on a saved run, returns its output and the forwarding CSV."""
    with tempfile.TemporaryDirectory() as directory:
        data = {"footprint": None, "trials": trials, "searches": searches}
        meta = meta if meta is not None else {"parameters": {"repeats": repeats}}
        meta = {**meta, "skipped": skipped or {}}
        Path(directory, "summary.json").write_text(json.dumps(data))
        Path(directory, "meta.json").write_text(json.dumps(meta))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            bench_module.cmd_report(argparse.Namespace(runs=[directory]))
        path = Path(directory, test + ".csv")
        rows = list(csv.DictReader(io.StringIO(path.read_text()))) if path.exists() else []
    return out.getvalue(), rows


class DeltaTest(unittest.TestCase):
    def test_leaves_out_the_cached_capture_drops(self) -> None:
        delta = bench_module.counters_delta(status(100, 0), status(40, 2))
        self.assertEqual(delta, {"alerts.opened": 2})


class SaveTest(unittest.TestCase):
    def test_a_summary_saved_again_rewrites_its_trial_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bench = bench_module.Bench(argparse.Namespace(), None, None, directory)
            summary = {"name": "inventory-S1", "pass": True, "why": ""}
            with contextlib.redirect_stdout(io.StringIO()):
                bench.save(summary)
                summary.update({"pass": False, "why": "reload None s"})
                bench.save(summary)
            saved = json.loads(Path(directory, "inventory-S1", "summary.json").read_text())
        self.assertEqual(saved, summary)

    def test_a_body_that_does_not_end_raises(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bench = bench_module.Bench(argparse.Namespace(), None, None, directory)
            with self.assertRaisesRegex(RuntimeError, "did not call end"):
                bench.measure("idle-S0", lambda _t: None, bench_module.always)


class ReportTest(unittest.TestCase):
    def test_unconfirmed_passed_level(self) -> None:
        trials = trial(75, [True], 20) + trial(80, [False, False, False], 20)
        found = search({75: [True], 80: [False, False, False]}, 75, 80)
        text, rows = report([found], trials)
        self.assertIn("| S0 | mix | 75 (unconfirmed) |", text)
        self.assertIn("80 (3/3 failed)", text)
        self.assertEqual(rows[0]["passed"], "75")
        self.assertEqual(rows[0]["passed_confirmed"], "False")
        self.assertEqual(rows[0]["failed_count"], "3/3")

    def test_one_quick_trial_is_confirmed(self) -> None:
        found = search({75: [True], 80: [False]}, 75, 80)
        text, rows = report([found], trial(75, [True], 20) + trial(80, [False], 20), repeats=1)
        self.assertIn("| 75 |", text)
        self.assertEqual(rows[0]["passed_confirmed"], "True")

    def test_failed_level_with_one_failure_is_a_valid_end(self) -> None:
        found = search({68: [True] * 3, 72: [True, False, True]}, 68, 72)
        trials = trial(68, [True] * 3, 120) + trial(72, [True, False, True], 120)
        text, rows = report([found], trials)
        self.assertIn("| 68 |", text)
        self.assertIn("72 (1/3 failed)", text)
        self.assertEqual(rows[0]["passed_confirmed"], "True")
        self.assertEqual(rows[0]["failed_count"], "1/3")

    def test_lengths_at_both_ends(self) -> None:
        found = search({5500: [True] * 3, 6000: [False] * 3}, 5500, 6000)
        trials = trial(5500, [True] * 3, 120.0) + trial(6000, [False] * 3, 116.7)
        for t in trials[3:]:
            t["seconds"] = 116.7
        text, rows = report([found], trials)
        self.assertEqual(rows[0]["passed_seconds"], "120.0-120.2")
        self.assertEqual(rows[0]["failed_seconds"], "116.7")
        self.assertIn("120.0-120.2", text)

    def test_runs_without_a_passed_level(self) -> None:
        found = search({10: [False]}, None, 10)
        _text, rows = report([found], trial(10, [False], 20))
        self.assertEqual(rows[0]["passed_confirmed"], "")
        self.assertEqual(rows[0]["passed_seconds"], "")

    def test_delivery_bracket_comes_from_the_final_levels(self) -> None:
        # The trial summaries say delivery_pass true, the alert test corrected it afterwards.
        levels = {
            "64": {"pass": [True] * 3, "delivery_pass": [True] * 3},
            "100": {"pass": [True], "delivery_pass": [True]},
            "128": {"pass": [True] * 3, "delivery_pass": [False] * 3},
        }
        found = {
            "test": "alerts",
            "state": "S1",
            "profile": None,
            "passed": 128,
            "failed": None,
            "delivery_passed": 100,
            "delivery_failed": 128,
            "levels": levels,
        }
        trials = [
            {"test": "alerts", "state": "S1", "profile": None, "level": 128, "pass": True}
            | {"delivery_pass": True}
        ]
        text, _ = report([found], trials, test="alerts")
        self.assertIn("128 (3/3 failed)", text)
        self.assertIn("| 100 (unconfirmed) |", text)

    def test_meta_without_parameters(self) -> None:
        trials = [{"test": "idle", "state": "S0", "pass": True}]
        text, _ = report([], trials, meta={})
        self.assertIn("### idle", text)

    def test_search_without_parameters_leaves_the_confirmation_blank(self) -> None:
        found = {
            "test": "forwarding",
            "state": "S1",
            "profile": None,
            "passed": 128,
            "failed": 256,
            "levels": {"128": {"pass": [True, True, True]}, "256": {"pass": [True, False, False]}},
        }
        trials = [
            {"test": "forwarding", "state": "S1", "profile": None, "level": 128, "pass": True}
            | {"seconds": 120.0},
            {"test": "forwarding", "state": "S1", "profile": None, "level": 256, "pass": False}
            | {"seconds": 119.5},
        ]
        text, _ = report([found], trials, meta={})
        self.assertIn("| 128 |", text)
        self.assertIn("256 (2/3 failed)", text)
        self.assertIn("120.0", text)
        self.assertIn("119.5", text)
        self.assertNotIn("unconfirmed", text)

    def test_skipped_section(self) -> None:
        text, _ = report([], [], skipped={"blocklist memory": "skipped: no DROP snapshot"})
        self.assertIn("### skipped\n\n- blocklist memory: skipped: no DROP snapshot\n", text)
        self.assertNotIn("### skipped", report([], [])[0])


def facts(rss: int | None, kb: int | None, absent: bool = False) -> dict[str, Any]:
    return {"rss_marmotd_median_kb": rss, "tmpfs_kb": kb, "tmpfs_absent": absent}


class MemoryTest(unittest.TestCase):
    def test_parses_the_answer_of_the_router(self) -> None:
        self.assertEqual(bench_module.parse_tmpfs("absent\n"), (True, None))
        self.assertEqual(bench_module.parse_tmpfs("size 1234\n"), (False, 1234))
        self.assertEqual(bench_module.parse_tmpfs("failed\n"), (False, None))
        self.assertEqual(bench_module.parse_tmpfs(""), (False, None))

    def test_a_measured_trial_has_no_problem(self) -> None:
        self.assertEqual(bench_module.memory_problems(facts(900, 40), facts(800, 0, True)), [])

    def test_no_rss_samples_fail(self) -> None:
        problems = bench_module.memory_problems(facts(None, 40), facts(800, 0, True))
        self.assertEqual(problems, ["rss not measured"])

    def test_failed_du_fails_and_is_not_zero(self) -> None:
        problems = bench_module.memory_problems(facts(900, None), facts(800, 0, True))
        self.assertEqual(problems, ["tmpfs not measured"])

    def test_absent_directory_after_the_lists_fails(self) -> None:
        problems = bench_module.memory_problems(facts(900, 0, True), facts(800, 0, True))
        self.assertEqual(problems, ["tmpfs not measured"])

    def test_baseline_without_rss_fails(self) -> None:
        self.assertEqual(bench_module.baseline_problems(facts(None, 0, True)), ["rss not measured"])

    def test_baseline_with_failed_du_fails(self) -> None:
        self.assertEqual(bench_module.baseline_problems(facts(800, None)), ["tmpfs not measured"])

    def test_baseline_with_absent_directory_is_fine(self) -> None:
        self.assertEqual(bench_module.baseline_problems(facts(800, 0, True)), [])

    def test_clean_baseline_without_a_directory_is_zero(self) -> None:
        class Dut:
            def stop_sampler(self) -> str:
                return (
                    "T 100 1.0\nmem marmotd VmRSS: 900 kB\nT 101 2.0\nmem marmotd VmRSS: 910 kB\n"
                )

            def status(self) -> dict[str, Any]:
                return status(0, 0)

            def run(self, _script: str, check: bool = True) -> str:  # noqa: ARG002
                return "absent\n"

        bench = bench_module.Bench.__new__(bench_module.Bench)
        bench.dut = Dut()
        t = argparse.Namespace(t0=0, t1=1000)
        got = bench.memory_facts(t)
        self.assertEqual((got["tmpfs_absent"], got["tmpfs_kb"]), (True, 0))
        self.assertEqual(got["rss_marmotd_median_kb"], 905)
        self.assertEqual(bench_module.memory_problems(facts(900, 40), got), [])


if __name__ == "__main__":
    unittest.main()
