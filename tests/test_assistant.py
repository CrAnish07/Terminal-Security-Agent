"""Tests for the Python audit adapter. No network or API key is required."""

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from assistant.client import AuditError, run_audit
from assistant.main import main
from assistant.routing import resolve_scope


REPORT = {
    "scope": ["ssh"],
    "checks": [{"name": "ssh", "status": "complete", "findings": []}],
    "summary": {
        "risk": "none",
        "coverage": "complete",
        "checks": {"total": 1, "complete": 1},
        "prioritized_findings": [],
    },
}


class RoutingTests(unittest.TestCase):
    def test_scopes(self):
        for request, scope in (
            ("Check my SSH security", "ssh"),
            ("Review file permissions", "permissions"),
            ("Check user accounts", "accounts"),
            ("List open ports", "listeners"),
            ("Check all ports", "listeners"),
            ("Run a full audit", "all"),
            ("Check firewall status", "firewall"),
        ):
            self.assertEqual(resolve_scope(request), scope)

    def test_ambiguous_and_command_requests(self):
        for request in ("", "ssh and firewall", "do not check ssh", "ssh; echo hi", "run ls", "delete all accounts"):
            self.assertIsNone(resolve_scope(request))


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.binary = Path(self.directory.name) / "secagent"
        self.binary.touch()

    @patch("assistant.client.subprocess.run")
    def test_fixed_arguments_and_valid_report(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, json.dumps(REPORT), "")
        result = run_audit("ssh", self.binary)
        self.assertEqual(result.report, REPORT)
        args, kwargs = run.call_args
        self.assertEqual(args[0], [str(self.binary.resolve()), "audit", "--scope", "ssh", "--format", "json"])
        self.assertIs(kwargs["shell"], False)
        self.assertEqual(kwargs["timeout"], 40)

    @patch("assistant.client.subprocess.run")
    def test_invalid_scope_never_runs(self, run):
        with self.assertRaises(AuditError):
            run_audit("ssh; echo hi", self.binary)
        run.assert_not_called()

    @patch("assistant.client.subprocess.run")
    def test_incomplete_audit_is_preserved(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, json.dumps(REPORT), "")
        self.assertEqual(run_audit("ssh", self.binary).exit_code, 1)

    @patch("assistant.client.subprocess.run")
    def test_failures(self, run):
        for response in (
            subprocess.CompletedProcess([], 2, "", "invalid argument"),
            subprocess.CompletedProcess([], 0, "invalid JSON", ""),
            subprocess.CompletedProcess([], 0, "{}", ""),
        ):
            run.return_value = response
            with self.assertRaises(AuditError):
                run_audit("ssh", self.binary)
        run.side_effect = subprocess.TimeoutExpired("secagent", 40)
        with self.assertRaisesRegex(AuditError, "timed out"):
            run_audit("ssh", self.binary)

    def test_missing_binary(self):
        with self.assertRaisesRegex(AuditError, "binary not found"):
            run_audit("ssh", self.binary.parent / "missing")


class InterfaceTests(unittest.TestCase):
    @patch("assistant.main.explain_report")
    @patch("assistant.main.run_audit")
    def test_json_does_not_call_model_by_default(self, run, explain):
        from assistant.client import AuditResult

        run.return_value = AuditResult(REPORT, 0)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(["--scope", "ssh", "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue()), REPORT)
        explain.assert_not_called()

    @patch("assistant.main.explain_report", return_value="Review the SSH settings.")
    @patch("assistant.main.run_audit")
    def test_opt_in_explanation(self, run, explain):
        from assistant.client import AuditResult

        run.return_value = AuditResult(REPORT, 0)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(["--scope", "ssh", "--format", "json", "--explain"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())["explanation"], "Review the SSH settings.")
        explain.assert_called_once_with(REPORT)


if __name__ == "__main__":
    unittest.main()
