# Architecture

The Go CLI is the planned entry point for local Linux audits. The Python
assistant remains a separate, optional interface. Its integration with the Go
audit engine is still pending.

## Package responsibilities

- `cmd/secagent` starts the CLI.
- `internal/cli` parses commands and prints results.
- `internal/audit` will contain predefined checks for network listeners,
  firewalls, file permissions, accounts and SSH configuration.
- `internal/executor` will run approved utilities with fixed arguments, timeouts
  and output limits. It must not invoke a shell.
- `internal/report` defines the shared report data model. JSON and Markdown
  rendering will follow.
- `assistant` contains the original Python assistant and its dependencies.
- `skills/linux-security-audit` is reserved for the agent skill package.

## Current state

The Go entry point supports help and version output. Audit commands are not
implemented yet. The report types are an initial draft. The original Python
assistant still uses its prefix-based shell validation and should not be relied
on for secure execution. Replace that execution path with approved Go audit
operations before using it on real systems.

## Next steps

1. Implement the controlled executor and audit scope restrictions.
2. Add Linux audit checks and report rendering.
3. Add regression tests as each security control is implemented.
4. Connect the optional Python assistant to the Go CLI using JSON.
5. Prepare Linux releases, a manual page and the agent skill package.
