"""Run only predefined secagent audits and decode their JSON reports."""

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess

SCOPES = ("all", "listeners", "firewall", "ssh", "permissions", "accounts")
DEFAULT_BINARY = Path(__file__).resolve().parent.parent / "secagent"


class AuditError(Exception):
    """The audit process could not produce a usable report."""


@dataclass
class AuditResult:
    report: dict
    exit_code: int


def run_audit(scope: str, binary: Path = DEFAULT_BINARY) -> AuditResult:
    if scope not in SCOPES:
        raise AuditError(f"Unknown audit scope: {scope!r}")
    binary = Path(binary).expanduser().resolve()
    if not binary.is_file():
        raise AuditError(
            f"secagent binary not found at {binary}. Build it with "
            "'go build -o secagent ./cmd/secagent' from the repository root."
        )
    args = [str(binary), "audit", "--scope", scope, "--format", "json"]
    try:
        completed = subprocess.run(
            args, capture_output=True, text=True, timeout=40, check=False, shell=False
        )
    except subprocess.TimeoutExpired as exc:
        raise AuditError("The audit timed out.") from exc
    except OSError as exc:
        raise AuditError(f"Could not run secagent: {exc}") from exc
    if completed.returncode not in (0, 1):
        raise AuditError(
            f"secagent exited with status {completed.returncode}: "
            f"{completed.stderr.strip()[:1000] or 'no diagnostic provided'}"
        )
    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise AuditError("secagent did not return valid JSON. Rebuild the binary.") from exc
    if (
        not isinstance(report, dict)
        or not isinstance(report.get("scope"), list)
        or not isinstance(report.get("checks"), list)
        or not isinstance(report.get("summary"), dict)
        or any(not isinstance(check, dict) for check in report["checks"])
    ):
        raise AuditError("Unrecognized secagent report. Rebuild the binary.")
    return AuditResult(report, completed.returncode)
