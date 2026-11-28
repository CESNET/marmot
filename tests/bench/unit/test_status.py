"""Tests the ubus calls to marmotd and the waits on its status on the host."""

import argparse
import shlex
import subprocess
import unittest
from typing import Any
from unittest import mock

import testbed
from test_search import bench_module


class StatusDut(testbed.Dut):
    """A router whose marmotd answers with the given statuses in turn, the last one forever."""

    def __init__(self, *statuses: dict[str, Any] | None) -> None:
        super().__init__()
        self.statuses = list(statuses)

    def status(self, tries: int = 3) -> dict[str, Any] | None:
        del tries
        return self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]


class UbusDut(testbed.Dut):
    """A router that records the scripts and answers each with `answer`."""

    def __init__(self, answer: str) -> None:
        super().__init__()
        self.answer, self.scripts = answer, []

    def run(self, script: str, check: bool = True, timeout: float = 60) -> str:
        del check, timeout  # Nothing runs.
        self.scripts.append(script)
        return self.answer


class UbusTest(unittest.TestCase):
    def test_parameters_are_one_quoted_argument(self) -> None:
        dut = UbusDut('{"addrs": []}')
        self.assertEqual(dut.ubus("device", {"mac": "02:00:0a:00:01:01"}), {"addrs": []})
        self.assertEqual(
            shlex.split(dut.scripts[0]),
            ["ubus", "call", "marmot", "device", '{"mac": "02:00:0a:00:01:01"}'],
        )

    def test_no_parameters(self) -> None:
        dut = UbusDut("{}")
        dut.ubus("status")
        self.assertEqual(dut.scripts, ["ubus call marmot status"])

    def test_an_answer_that_is_no_json_is_none(self) -> None:
        self.assertIsNone(UbusDut("Command failed: Not found").ubus("status"))


def bench(dut: testbed.Dut) -> "bench_module.Bench":
    bench = bench_module.Bench.__new__(bench_module.Bench)
    bench.dut = dut
    return bench


class AlertCeilingTest(unittest.TestCase):
    """The ceiling of the alert search, with the search itself left out."""

    def ceiling(self, quick: bool) -> tuple[int, list[str]]:
        events: list[str] = []
        b = bench_module.Bench.__new__(bench_module.Bench)
        b.args = argparse.Namespace(quick=quick)
        b.dut = mock.Mock()
        b.dut.wait_status.side_effect = lambda: (
            events.append("status") or {"counters": {"device_limit": 500}}
        )
        b.set_state = lambda *_, **__: events.append("S1")
        b.write = lambda: None
        b.search = mock.Mock(return_value=({}, {}))
        b.test_alerts()
        return b.search.call_args.args[4], events

    def test_quick_reads_no_limit(self) -> None:
        self.assertEqual(self.ceiling(quick=True), (32, []))

    def test_the_limit_is_read_after_s1_is_set(self) -> None:
        self.assertEqual(self.ceiling(quick=False), (450, ["S1", "status"]))


class InventoryJudgeTest(unittest.TestCase):
    """The verdict of the inventory trial, which restarts marmotd in its judge."""

    def verdict(
        self, size: str, failing: str = "", error: Exception | None = None
    ) -> tuple[bool, str]:
        """Returns the verdict, the command that starts with `failing` raises `error`."""

        def run(script: str, **_: object) -> str:
            if failing and script.startswith(failing):
                raise error
            return size if script.startswith("wc") else ""

        b = bench_module.Bench.__new__(bench_module.Bench)
        b.meta = {"neigh_gc_thresh3": 1024}
        b.set_state = lambda *_, **__: None
        b.gen = mock.Mock()
        b.dut = mock.Mock()
        b.dut.wait_status.return_value = {"counters": {"device_limit": 100}}
        b.dut.status.return_value = {"counters": {"devices": 100}}
        b.dut.run.side_effect = run
        summary = {"devices_end": 100, "evicted": 0}
        verdicts = []
        b.measure = lambda _name, _body, judge, **_: verdicts.append(judge(summary))
        b.inventory_state("S1")
        return verdicts[0]

    def test_reload_passes(self) -> None:
        ok, why = self.verdict("5300\n")
        self.assertTrue(ok, why)

    def test_missing_inventory_fails_the_trial(self) -> None:
        ok, why = self.verdict("")
        self.assertFalse(ok)
        self.assertIn("inventory.jsonl not read", why)

    def test_failed_start_fails_the_trial(self) -> None:
        error = RuntimeError("ssh failed: Connection refused")
        ok, why = self.verdict("5300\n", "/etc/init.d/marmot start", error)
        self.assertFalse(ok)
        self.assertIn("the restart of marmotd failed: ssh failed: Connection refused", why)

    def test_timed_out_read_fails_the_trial(self) -> None:
        error = subprocess.TimeoutExpired("ssh", 60)
        ok, why = self.verdict("5300\n", "wc", error)
        self.assertFalse(ok)
        self.assertIn("the restart of marmotd failed", why)


@mock.patch("time.sleep", lambda _: None)
class WaitUntilTest(unittest.TestCase):
    def test_returns_the_first_true_value(self) -> None:
        answers = iter([None, 0, "ready"])
        self.assertEqual(testbed.wait_until(lambda: next(answers), 60, 1, "ready"), "ready")

    def test_gives_up_after_the_limit(self) -> None:
        calls = []
        self.assertIsNone(testbed.wait_until(lambda: calls.append(1), 0, 1, "nothing"))
        self.assertEqual(len(calls), 1)  # It checks once even without time.

    def test_no_call_starts_after_the_limit(self) -> None:
        now = [0.0]
        calls = []

        def sleep(seconds: float) -> None:
            now[0] += seconds

        with mock.patch("time.time", lambda: now[0]), mock.patch("time.sleep", sleep):
            self.assertIsNone(testbed.wait_until(lambda: calls.append(now[0]), 5, 2, "nothing"))
        self.assertEqual(calls, [0, 2, 4])

    def test_logs_only_a_real_wait(self) -> None:
        with self.assertNoLogs("marmot-bench"):
            testbed.wait_until(lambda: True, 60, 1, "nothing")
        answers = iter([None, "ready"])
        with self.assertLogs("marmot-bench") as logs:
            testbed.wait_until(lambda: next(answers), 60, 1, "the router")
        self.assertEqual(logs.output, ["INFO:marmot-bench:waiting up to 60 s for the router"])


@mock.patch("time.sleep", lambda _: None)
class WaitForTest(unittest.TestCase):
    def test_gives_up_with_the_link_of_the_port(self) -> None:
        dut = testbed.Dut(port="lo")  # Every host has it, with a link that does not change.
        with (
            self.assertLogs("marmot-bench"),
            self.assertRaisesRegex(
                RuntimeError,
                r"^gave up waiting for the router after 0 s \(lo has a link, it changed 0 times",
            ),
        ):
            dut.wait_for(lambda: False, 0, 1, "the router")

    def test_without_a_port_no_link(self) -> None:
        with (
            self.assertLogs("marmot-bench"),
            self.assertRaisesRegex(RuntimeError, r"^gave up waiting for marmotd after 0 s$"),
        ):
            testbed.Dut().wait_for(lambda: None, 0, 1, "marmotd")


@mock.patch("time.sleep", lambda _: None)
class WaitStableTest(unittest.TestCase):
    def test_silent_marmotd_raises(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "marmotd does not answer"):
            bench(StatusDut(None)).wait_stable(limit=0.01)

    def test_returns_the_last_status(self) -> None:
        status = {"counters": {"devices": 5}}
        self.assertEqual(bench(StatusDut(None, status)).wait_stable(settle=0), status)


if __name__ == "__main__":
    unittest.main()
