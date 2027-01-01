# Architecture

The Go CLI runs predefined, read-only checks. The Python interface invokes it
with a fixed argument list and consumes JSON reports.

## Package responsibilities

- `cmd/secagent` starts the CLI.
- `internal/cli` parses commands and selects report formats.
- `internal/audit` runs listener, firewall, SSH, permission and account checks
  within the selected scope.
- `internal/executor` runs approved operations with fixed arguments, a timeout
  and bounded output. It invokes system utilities directly without a shell.
- `internal/report` defines report data and renders JSON and Markdown.
- `assistant` contains the Python CLI, scope routing, audit client and optional
  Gemini explanation adapter.
- `skills/linux-security-audit` contains the agent skill instructions.

## Listener check

On Linux the executor runs `ss -H -lntu`. On macOS it uses `lsof` field output
to inspect TCP listeners and bound, unconnected UDP sockets. The check counts
observed sockets and records wildcard bindings as informational findings.
Repeated bindings are grouped by protocol, address and address family.
Firewalls, routing and other controls can affect reachability. macOS visibility depends on process permissions. Missing utilities
and unsupported platforms produce a skipped check. Execution and parsing
failures produce an error status. Both cause a nonzero CLI exit status.

## Firewall check

The executor queries the macOS Application Firewall, or UFW on Linux when
installed, otherwise firewalld. The check reports the selected manager's state.
It does not inspect rules or determine the reachability of services.

## SSH check

The executor tries `sshd -G`, followed by `sshd -T` if needed. The check
reviews root login, password authentication and empty-password settings in the
default configuration. When effective configuration is unavailable, a bounded
static reader follows global includes and evaluates explicit directives only.
It stops at `Match` and does not infer defaults. Connection-specific policies
are outside the scope of this check.

## Permission check

The check uses file metadata for selected system paths, SSH host private keys
and immediate entries in the sudoers and SSH configuration drop-in directories.
It reviews ownership and write permissions, with stricter access checks for
private keys and password databases. Symbolic links are reported without
following the final path component. Directory enumeration is bounded.

## Account check

Linux reads the local `/etc/passwd` database. macOS queries local Directory
Services for account names and UIDs. The check identifies additional UID 0
accounts, duplicate UIDs and an unexpected root UID. Linux also checks for empty
password fields in `/etc/passwd`. Password hashes and remote directory accounts
are outside the scope of this check.

## Report summary

The report package aggregates check statuses and finding severities. It orders
findings by severity, then by check, title and evidence for stable output.
Unknown severities are counted separately. The risk label reflects the highest
observed severity, and coverage records whether all requested checks completed.
JSON includes the summary and original check results. Markdown and text render
the prioritized findings with recommendations.

## Python integration

The Python client validates the scope and invokes the trusted `secagent` binary
with a fixed argument list, without a shell. It preserves reports from
incomplete audits and handles process, timeout and JSON errors. Interactive
requests map to predefined scopes. Optional Gemini explanations require
`--explain`, which sends the report to the provider. The model has no tools.
Python tests use mocks and require no API key.

## Linux release packaging

The release builder cross-compiles static Linux amd64 and arm64 binaries with
version metadata, then packages each with the manual page, skill and installation
instructions. It writes deterministic tarballs and a SHA-256 manifest. The
archives are generated in `dist/` and are excluded from Git.

## Next steps

1. Exercise all checks on Linux hosts with the relevant system utilities installed.
2. Establish release signing and distribution when publishing is needed.
