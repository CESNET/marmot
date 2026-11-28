"""Tests the log of a run on the host."""

import argparse
import logging
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_search import bench_module

ARGS = argparse.Namespace(lan="ens17", wan="ens16", dut_mac="02:00:00:00:00:01")


class ResetAfterTest(unittest.TestCase):
    def reset_after(self, error: BaseException | None) -> tuple[bool, list[str]]:
        with (
            mock.patch.object(bench_module, "reset", side_effect=error),
            self.assertLogs("marmot-bench") as logs,
        ):
            done = bench_module.reset_after(mock.Mock(), ARGS)
        return done, logs.output

    def test_reset(self) -> None:
        done, _ = self.reset_after(None)
        self.assertTrue(done)

    def test_interrupted_reset_tells_how_to_reset(self) -> None:
        done, output = self.reset_after(KeyboardInterrupt())
        self.assertFalse(done)
        self.assertIn("reset --lan ens17 --wan ens16 --dut-mac 02:00:00:00:00:01", output[-1])

    def test_failed_reset_tells_why_and_how(self) -> None:
        done, output = self.reset_after(RuntimeError("no router answers"))
        self.assertFalse(done)
        self.assertIn("not reset: no router answers. Reset it with:", output[-1])


class LogToTest(unittest.TestCase):
    def test_the_log_goes_into_the_results(self) -> None:
        root = logging.getLogger()
        handlers, level = list(root.handlers), root.level
        with tempfile.TemporaryDirectory() as directory:
            try:
                root.setLevel(logging.INFO)
                bench_module.log_to(directory)
                bench_module.log.info("trial started")
            finally:
                for handler in root.handlers[len(handlers) :]:
                    handler.close()
                root.handlers, root.level = handlers, level
            line = Path(directory, "run.log").read_text()
        self.assertRegex(line, r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d INFO trial started\n$")


if __name__ == "__main__":
    unittest.main()
