"""Test the lightweight runner without compiling Rust or allocating large buffers."""

import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import accept_threshold_light as light


class LightAcceptanceTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(light, "OUTPUT", directory))
        self.report = directory / "report.json"

    def test_process_sampling_includes_only_our_group(self):
        with patch("subprocess.check_output", return_value=" 42 900\n 7 999999\n42 200\n"):
            self.assertEqual(light.group_kib(42), 1100)

    def test_extra_build_memory_requires_github_hosted_actions(self):
        for env in [
            {},
            {"CI": "true"},
            {"GITHUB_ACTIONS": "true"},
            {"RUNNER_ENVIRONMENT": "github-hosted"},
            {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "self-hosted"},
        ]:
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True):
                self.assertEqual(light.build_limit_mib(), 2000)

    def test_hosted_build_budget_does_not_apply_to_cases(self):
        artifact = json.dumps({
            "reason": "compiler-artifact",
            "target": {"name": "threshold_light"},
            "executable": sys.executable,
        })
        with patch.dict(os.environ, GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted"), \
                patch.object(light, "run_phase", return_value=artifact) as run:
            binary = light.build_example({"name": "build"})
            self.assertEqual(run.call_args.args[2:], (1200, 2048))
            for name in light.CASES:
                run.return_value = ("QTN PARAMETER CHECKS: ALL CHECKS PASSED" if name == "parameters"
                                    else f"done\nQTN-LIGHT-PASS {name}")
                light.run_case({"name": name}, binary)
                self.assertEqual(run.call_args.args[2:], (light.case_timeout(name), 768))
                self.assertLessEqual(light.case_timeout(name), 900)

    def test_workspace_test_profile_keeps_the_build_watchdog(self):
        artifact = json.dumps({
            "reason": "compiler-artifact",
            "target": {"name": "threshold_light"},
            "executable": sys.executable,
        })
        with patch.dict(os.environ, {}, clear=True), patch.object(
            light, "run_phase", return_value=artifact
        ) as run:
            row = {"name": "build"}
            light.build_example(row, "test")
            command = run.call_args.args[1]
            self.assertEqual(row["profile"], "test")
            self.assertEqual(command[-2:], ["--profile", "test"])
            self.assertEqual(command[command.index("-j") + 1], "1")
            self.assertNotIn("--config", command)
            self.assertEqual(run.call_args.args[2:], (1200, 2000))

    def test_local_build_includes_limit_and_stops_one_kib_above(self):
        cmd = [sys.executable, "-B", "-c", "import time; time.sleep(0.2)"]
        with patch.dict(os.environ, {}, clear=True), patch.object(light, "group_kib") as rss:
            for mib in (1059, 2000):
                rss.return_value = mib * 1024
                row = {"name": "build"}
                light.run_phase(row, cmd, 5, light.build_limit_mib())
                self.assertEqual(row["peak_sampled_mib"], mib)
            rss.return_value += 1
            with self.assertRaisesRegex(RuntimeError, "RSS exceeded 2000 MiB .*2001 MiB"):
                light.run_phase({"name": "build"}, cmd, 5, light.build_limit_mib())

    def test_replay_hosted_build_rss_sample(self):
        # Replay the first over-budget sample from job 150644188990 without a real build.
        cmd = [sys.executable, "-B", "-c", "import time; time.sleep(0.2)"]
        with patch.dict(os.environ, GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted"), \
                patch.object(light, "group_kib", return_value=1052 * 1024) as rss:
            row = {"name": "build"}
            light.run_phase(row, cmd, 5, light.build_limit_mib())
            self.assertEqual(row["peak_sampled_mib"], 1052)
            rss.return_value = 2001 * 1024
            light.run_phase({"name": "build"}, cmd, 5, light.build_limit_mib())
            with patch.dict(os.environ, RUNNER_ENVIRONMENT="self-hosted"):
                with self.assertRaisesRegex(RuntimeError, "RSS exceeded 2000 MiB .*2001 MiB"):
                    light.run_phase({"name": "build"}, cmd, 5, light.build_limit_mib())
            with self.assertRaisesRegex(RuntimeError, "RSS exceeded 768 MiB"):
                light.run_phase({"name": "vetkd"}, cmd, 5, light.RUN_MIB)
            rss.return_value = 2048 * 1024 + 1
            with self.assertRaisesRegex(RuntimeError, "RSS exceeded 2048 MiB"):
                light.run_phase({"name": "build"}, cmd, 5, light.build_limit_mib())

    def test_watchdog_stops_idle_child_on_budget_or_missing_accounting(self):
        # The child only sleeps. Simulate a high reading or broken monitor.
        for rss, timeout, error in [(2049, 5, "RSS exceeded"), (0, 5, "accounting"), (1, 0, "0s")]:
            with self.subTest(error=error), patch.object(light, "group_kib", return_value=rss):
                row = dict(name="idle")
                with self.assertRaisesRegex(RuntimeError, error):
                    light.run_phase(row, [sys.executable, "-B", "-c", "import time; time.sleep(10)"],
                                    timeout=timeout, limit=2)
                self.assertLess(row["elapsed_seconds"], 5)

    def test_cleanup_preserves_the_budget_error_only_for_an_exited_group(self):
        killpg = os.killpg

        def terminate_then_deny(pgid, sig):
            if sig == light.signal.SIGTERM:
                return killpg(pgid, sig)
            raise PermissionError("group exited")

        cmd = [sys.executable, "-B", "-c", "import time; time.sleep(10)"]
        for remaining, expected in [(0, RuntimeError), (32, PermissionError)]:
            row = {"name": "build"}
            with self.subTest(remaining=remaining), patch("os.killpg", side_effect=terminate_then_deny), \
                    patch.object(light, "group_kib", side_effect=[(light.BUILD_MIB + 5) * 1024, remaining]):
                with self.assertRaisesRegex(expected, "RSS exceeded" if not remaining else "group exited"):
                    light.run_phase(row, cmd, 5, light.BUILD_MIB)
                self.assertEqual(row["peak_sampled_mib"], light.BUILD_MIB + 5)

    def test_no_operator_environment(self):
        with patch.dict(os.environ, QTN_SIGNER_PASSPHRASE="ignored", RAYON_NUM_THREADS="32"):
            env = light.restricted_env()
        self.assertNotIn("QTN_SIGNER_PASSPHRASE", env)
        self.assertEqual(env["RAYON_NUM_THREADS"], "1")

    def test_lock_preserves_active_report(self):
        self.report.write_text("active")
        with (light.OUTPUT / "run.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaisesRegex(RuntimeError, "already running"):
                light.accept()
        self.assertEqual(self.report.read_text(), "active")

    def test_failed_preflight_replaces_stale_success(self):
        self.report.write_text('{"status":"passed"}')
        with patch.object(light, "group_kib", return_value=0), patch("shutil.which", return_value="ok"):
            with self.assertRaisesRegex(RuntimeError, "cannot monitor"):
                light.accept()
        self.assertEqual(json.loads(self.report.read_text())["status"], "failed")

    def test_missing_or_wrong_case_cannot_pass(self):
        for output in ["", "not finished", "done\nQTN-LIGHT-PASS sign"]:
            with patch.object(light, "run_phase", return_value=output):
                with self.assertRaisesRegex(RuntimeError, "completion marker"):
                    light.run_case(dict(name="pair"), "example")

    def test_changed_source_cannot_pass(self):
        def fake_run(row, *_):
            row.update(elapsed_seconds=1, peak_sampled_mib=1)
            return "dummy"

        with contextlib.ExitStack() as stack:
            stack.enter_context(patch("shutil.which", return_value="ok"))
            stack.enter_context(patch.object(light, "group_kib", return_value=1))
            stack.enter_context(patch.object(light, "source_digest", side_effect=["a", "b"]))
            stack.enter_context(patch.object(light, "build_example", side_effect=fake_run))
            stack.enter_context(patch.object(light, "run_case", side_effect=fake_run))
            with self.assertRaisesRegex(RuntimeError, "inputs changed"):
                light.accept()
        report = json.loads(self.report.read_text())
        self.assertFalse(report["full_acceptance"])
        self.assertEqual(report["status"], "failed")
        self.assertEqual([row["name"] for row in report["phases"]], ["build", *light.CASES])


if __name__ == "__main__":
    unittest.main()
