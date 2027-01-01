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

## Linux releases and agent skill

Build versioned Linux tarballs and checksums from the repository root. The
builder requires Go and Python 3.10 or newer.

```bash
python3 scripts/build_linux_release.py --version 0.1.0-dev
(cd dist && sha256sum -c SHA256SUMS)
```

The default build produces amd64 and arm64 archives in `dist/`. Select one
architecture with `--arch amd64` or `--arch arm64`. Use `--output DIR` to
choose another directory. `SOURCE_DATE_EPOCH` controls archive timestamps and
defaults to zero. Builds use the local Go toolchain and disable module downloads.

Each archive includes the binary, manual page, release instructions and
`linux-security-audit` skill. Extract it and follow its README for installation.
The source skill is also available in `skills/linux-security-audit/`. Copy that
directory into your agent's skills directory to make it available for discovery.
The skill requires a trusted `secagent` binary on the host being audited.

Release archives are generated locally and ignored by Git. Publishing or signing
a release is a separate step.

## Project layout

```text
cmd/secagent/                 CLI entry point
internal/cli/                 Argument parsing
internal/audit/               Predefined audit checks
internal/executor/            Fixed-argument utility execution
internal/report/              Report types and rendering
assistant/                    Python audit interface
skills/linux-security-audit/  Agent skill
docs/                         Architecture and roadmap
```

## Python assistant

The Python interface runs the built Go CLI with predefined scopes and parses
its JSON report. Python 3.10 or newer is required. No Python dependencies or
API key are needed for local audits.

```bash
go build -o secagent ./cmd/secagent
python3 main.py
python3 main.py --scope ssh
python3 main.py --scope permissions --format json
python3 main.py --scope all --binary ./secagent
python3 -m unittest discover -s tests -v
```

With a terminal, the interface accepts requests such as `Check my SSH security`
or `Run a full audit`. Requests must map to one supported scope. Use `exit` to
quit. The CLI accepts `all`, `listeners`, `firewall`, `ssh`, `permissions` and
`accounts`. Rebuild `secagent` after changing the Go code.

### Optional Gemini explanations

```bash
python3 -m pip install -r requirements.txt
# Set GOOGLE_API_KEY in your environment or in a repository-root .env file.
python3 main.py --scope ssh --explain
```

The `--explain` option sends the audit report to Gemini, including any account
names and other evidence in the report. Omit it to keep report processing local.
The model receives the report for explanation and has no command execution tools.
If explanation fails, the local report is still printed and the command exits
with status 2.

See [the architecture guide](docs/architecture.md) for the roadmap.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, tests and pull request guidance.
