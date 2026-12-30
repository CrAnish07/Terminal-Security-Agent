# Terminal Security Agent

Terminal Security Agent is being rebuilt as `secagent`, a Linux security audit
CLI written in Go, with an optional Python AI assistant and an agent skill.

## Current status

The Go CLI scaffold supports help and version output. Audit operations, report
rendering and AI integration are planned. See [the architecture guide](docs/architecture.md)
for the implementation roadmap.

## Run the Go CLI

Install Go 1.22 or newer, then run these commands from the repository root.

```bash
go run ./cmd/secagent --help
go run ./cmd/secagent --version
go build -o secagent ./cmd/secagent
./secagent --help
```

The planned `audit` command currently reports that it is not implemented.

## Project layout

```text
cmd/secagent/                 CLI entry point
internal/cli/                 Command parsing
internal/audit/               Linux audit operations (planned)
internal/executor/            Controlled command execution (planned)
internal/report/              Report data types
assistant/                    Original Python assistant
skills/linux-security-audit/  Agent skill package (planned)
docs/                         Architecture and documentation
```

## Original Python assistant

The original assistant is retained during the migration. Its dependencies are
in `assistant/requirements.txt`, and `python main.py` remains the compatibility
entry point. It requires a Google API key for Gemini.

The original assistant uses prefix-based shell validation and is unsafe for
untrusted input. Avoid running it on systems where unintended commands could
cause harm. The Go audit engine is intended to replace that execution path with controlled, predefined audit operations.
