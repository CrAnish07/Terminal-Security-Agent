# Contributing to Terminal Security Agent

Thanks for helping improve Terminal Security Agent. Contributions can include
bug fixes, audit checks, tests, documentation and usability improvements.

## Before you start

Search existing issues and pull requests for related work. For a substantial
change, open an issue to discuss the approach before investing in implementation.
Small fixes can go directly into a pull request.

Security vulnerabilities may contain sensitive information. If the repository's
**Security** tab offers private vulnerability reporting, use it. Otherwise,
contact a maintainer privately to arrange a disclosure. Keep exploit details,
credentials and personal audit data out of public issues and pull requests.

## Set up a development environment

Install Go 1.22 or newer and Python 3.10 or newer. Clone your fork or a checkout
you can push to, then run these commands from the repository root.

```bash
go version
python3 --version
go build -o secagent ./cmd/secagent
./secagent --help
python3 main.py --scope ssh
```

Local Python audits and the test suite use the standard library. Optional Gemini
explanations require additional dependencies and an API key. The `--explain`
flag sends the audit report to Gemini. Use a sanitized report or a test fixture
when experimenting with external services.

Live audits support Linux and macOS. Linux listener checks need `ss` from
iproute2, and macOS uses `lsof`. Other checks depend on available system tools
and permissions. See the [README](README.md) for check coverage and limitations.

## Make a change

1. Create a branch from the current main branch.
2. Keep the change focused and add regression tests for behavior you change.
3. Run the relevant tests and review the diff before committing.
4. Push your branch and open a pull request against `main`.

```bash
git switch -c fix/describe-your-change
git diff
```

Use `gofmt` for Go files. Keep Python code compatible with Python 3.10 and
prefer standard-library dependencies for the local audit path. Update the
README or [architecture guide](docs/architecture.md) when behavior, flags or
coverage changes.

## Run the checks

```bash
gofmt -l cmd internal
go test ./...
go vet ./...
python3 -m unittest discover -s tests -v
git diff --check
```

The `gofmt -l` command should print no filenames. Run `gofmt -w` on the Go
files you changed to fix formatting. Tests should use fixtures and mocks where
possible so they run without API keys, elevated privileges or a particular host
configuration.

GitHub Actions runs formatting, vetting, Go tests, a CLI build and smoke test,
and Python tests on Linux and macOS for pushes and pull requests. The Go matrix
includes the minimum supported version and the latest stable release. CI uses
Python 3.12 and does not require Gemini credentials.

For changes to release packaging, build archives in a temporary output directory
and verify the checksums.

```bash
release_dir=$(mktemp -d)
python3 scripts/build_linux_release.py --version 0.1.0-dev --output "$release_dir"
(cd "$release_dir" && sha256sum -c SHA256SUMS)
```

On macOS, use `shasum -a 256 -c SHA256SUMS` in place of `sha256sum -c`.
Generated binaries and release archives are ignored by Git. Keep them out of
pull requests.

## Audit implementation guidelines

- Keep checks read-only and limit them to the selected scope.
- Run system utilities through `internal/executor` with predefined arguments,
  timeouts and output limits. Avoid shell execution and arbitrary user commands.
- Report missing utilities, permission failures and incomplete coverage clearly.
  A completed check can still contain findings.
- Never include passwords, private keys or raw credential material in findings,
  test fixtures, logs or example reports.
- Add tests for normal results, malformed output and unavailable or failed checks.
  Test platform-specific parsing with fixtures where possible.

The main Go packages live under `internal/`. The Python interface is in
`assistant/`, release tooling is in `scripts/`, and the agent skill is in
`skills/linux-security-audit/`.

## Pull requests

Describe the problem, the change and how you verified it. Include relevant
platform details for OS-specific changes and note any checks you could not run.
Link related issues and keep report examples sanitized.

Use a descriptive commit message such as
`fix: handle missing firewall utility` or `docs: clarify audit setup`.
