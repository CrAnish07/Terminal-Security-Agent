"""CLI and interactive interface for the Go audit engine."""

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from assistant.client import AuditError, DEFAULT_BINARY, SCOPES, run_audit
from assistant.explain import ExplanationError, explain_report
from assistant.routing import resolve_scope


def render_text(report: dict) -> str:
    summary = report.get("summary", {})
    counts = summary.get("checks", {})
    lines = [
        "SECURITY AUDIT",
        f"Risk: {summary.get('risk', 'unknown')}",
        f"Coverage: {summary.get('coverage', 'unknown')} "
        f"({counts.get('complete', 0)}/{counts.get('total', 0)} checks complete)",
        "",
        "CHECK STATUS",
    ]
    for check in report.get("checks", []):
        lines.append(f"- {check.get('name', 'unknown')}: {check.get('status', 'unknown')}")
        if check.get("message"):
            lines.append(f"  {check['message']}")
    lines.extend(["", "PRIORITIZED FINDINGS"])
    findings = summary.get("prioritized_findings", [])
    if not findings:
        lines.append("No findings were reported.")
    for index, finding in enumerate(findings, 1):
        lines.extend([
            f"{index}. {finding.get('title', 'Finding')} "
            f"[{str(finding.get('severity', 'unknown')).upper()}] ({finding.get('check', 'unknown')})",
            f"   Evidence: {finding.get('evidence', '')}",
            f"   Recommendation: {finding.get('recommendation', '')}",
        ])
    return "\n".join(lines)


def execute(scope: str, args: argparse.Namespace) -> int:
    try:
        result = run_audit(scope, args.binary)
    except AuditError as exc:
        print(f"Audit error: {exc}", file=sys.stderr)
        return 2

    report = result.report
    explanation = None
    explanation_failed = False
    if args.explain:
        try:
            explanation = explain_report(report)
        except ExplanationError as exc:
            print(f"Explanation error: {exc}", file=sys.stderr)
            explanation_failed = True
    if args.format == "json":
        if explanation is not None:
            report = {**report, "explanation": explanation}
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report))
        if explanation is not None:
            print(f"\nGEMINI EXPLANATION\n{explanation}")
    return 2 if explanation_failed else result.exit_code


def interactive(args: argparse.Namespace) -> int:
    print("Terminal Security Agent. Ask for an audit or type 'exit'.")
    while True:
        try:
            request = input("Ask: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if request.lower() in {"exit", "quit"}:
            return 0
        scope = resolve_scope(request)
        if scope is None:
            print("Choose one scope: all, listeners, firewall, ssh, permissions, or accounts.")
            continue
        execute(scope, args)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run predefined secagent audits.")
    parser.add_argument("--scope", choices=SCOPES, help="Audit scope; omit for interactive mode")
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY, help="Trusted secagent binary")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument(
        "--explain", action="store_true",
        help="Send the audit report to Gemini for an explanation",
    )
    args = parser.parse_args(argv)
    if args.scope:
        return execute(args.scope, args)
    if not sys.stdin.isatty():
        return execute("all", args)
    return interactive(args)


if __name__ == "__main__":
    raise SystemExit(main())
