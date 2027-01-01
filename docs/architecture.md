# Architecture

The Go CLI runs predefined, read-only checks. The Python assistant remains
separate while integration is pending.

## Package responsibilities

- `cmd/secagent` starts the CLI.
- `internal/cli` parses commands and selects report formats.
- `internal/audit` runs listener, firewall, SSH, permission and account checks
  within the selected scope.
- `internal/executor` runs approved operations with fixed arguments, a timeout
  and bounded output. It invokes system utilities directly without a shell.
- `internal/report` defines report data and renders JSON and Markdown.
- `assistant` contains the original Python assistant.
- `skills/linux-security-audit` is reserved for the agent skill package.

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

## Next steps

1. Connect the optional Python assistant to the Go CLI using JSON and retire
   its prefix-based shell execution path.
2. Prepare Linux releases, a manual page and the agent skill package.
