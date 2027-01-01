# Terminal Security Agent

`secagent` is a read-only security audit CLI written in Go. It checks
TCP/UDP listeners, firewall manager status, SSH configuration, sensitive file
permissions and local user accounts.

## Build and run

Install Go 1.22 or newer. On Linux, install the `ss` utility (usually provided
by the `iproute2` package). On macOS, the check uses the system `lsof` utility.
Run from the repository root.

```bash
go test ./...
go build -o secagent ./cmd/secagent
./secagent --help
./secagent audit --scope listeners --format markdown
./secagent audit --scope firewall --format json
./secagent audit --scope ssh --format json
./secagent audit --scope permissions --format json
./secagent audit --scope accounts --format json
./secagent audit --format json
./secagent audit --format text
./secagent audit --format markdown
```

The default scope is `all`, which includes listeners, firewall, SSH,
permissions and accounts. The
default format is Markdown. Exit status 0 means all checks completed, 1 means
a check failed or was unavailable, and 2 indicates invalid arguments. A
wildcard binding is informational and does not establish external reachability.
The listener audit supports Linux and macOS. Missing utilities and unsupported
platforms produce a skipped check. On macOS, visibility depends on process
permissions and may be incomplete.

## Risk summaries and reports

All formats include the observed risk, check coverage and finding counts.
Markdown and plain text list findings in descending severity with evidence and
recommendations. JSON includes the same information in `summary` and retains
the per-check results in `checks`.

Risk is the highest observed severity. Informational findings produce an
`informational` rating when no higher severity is present. A completed set of
checks with no findings is rated `none`. When no findings are available and
checks are incomplete, the rating is `unknown`. Coverage is reported separately
because skipped or failed checks can leave risks unobserved.

## Firewall and SSH checks

The firewall check reads macOS Application Firewall status or Linux UFW status.
When UFW is absent, Linux uses firewalld if available. The result covers the
selected manager and does not evaluate packet-filter rules or external reachability.
Some Linux installations require additional privileges to query firewall status.

The SSH check evaluates the default server configuration using `sshd -G`,
falling back to `sshd -T` on older versions. It reviews root login, password
authentication and empty-password settings. If neither command succeeds, it
reads explicit global directives from `/etc/ssh/sshd_config` and its includes.
The static fallback does not assess defaults or `Match` rules. Connection-specific
rules are outside the scope of either check. Reports identify the evaluation mode.
The tool does not change SSH or firewall settings.

## Permission and account checks

The permission check inspects ownership and mode bits on selected system
configuration files, SSH host private keys and immediate entries in
`/etc/sudoers.d` and `/etc/ssh/sshd_config.d`. It checks shadow-file access on
Linux and `/etc/master.passwd` on macOS. It does not read file contents or follow
symbolic links at the inspected paths. Unreadable drop-in directories are
reported as incomplete.

The account check reviews local UID assignments for additional UID 0 accounts,
shared UIDs and an unexpected root UID. On Linux it also flags empty password
fields in `/etc/passwd`. On macOS it queries local Directory Services for names
and UIDs. Password hashes, remote directory accounts and authentication policy
are outside the scope of this check.

## Project layout

```text
cmd/secagent/                 CLI entry point
internal/cli/                 Argument parsing
internal/audit/               Predefined audit checks
internal/executor/            Fixed-argument utility execution
internal/report/              Report types and rendering
assistant/                    Original Python assistant
skills/linux-security-audit/  Planned agent skill package
docs/                         Architecture and roadmap
```

## Original Python assistant

The original assistant is retained during the migration. Its dependencies are
in `assistant/requirements.txt`, and `python main.py` remains the compatibility
entry point. It requires a Google API key for Gemini.

The original assistant uses prefix-based shell validation and is unsafe for
untrusted input. Avoid running it on systems where unintended commands could
cause harm. Integration with the Go audit engine is planned.

See [the architecture guide](docs/architecture.md) for the roadmap.
