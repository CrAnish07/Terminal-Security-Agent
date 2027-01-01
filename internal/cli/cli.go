// Package cli handles the secagent command line.
package cli

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/CrAnish07/Terminal-Security-Agent/internal/audit"
	"github.com/CrAnish07/Terminal-Security-Agent/internal/executor"
	"github.com/CrAnish07/Terminal-Security-Agent/internal/report"
)

const version = "0.1.0-dev"

const usage = `Usage: secagent [command]

Commands:
  audit       Run read-only security checks
  help        Show this help
  version     Show the version

Options:
  -h, --help     Show this help
  --version      Show the version

Run 'secagent audit --help' for audit options.
`

const auditUsage = `Usage: secagent audit [options]

Options:
  --scope string     Check scope: all, listeners, firewall, ssh, permissions or accounts (default "all")
  --format string    Report format: markdown, text or json (default "markdown")
  -h, --help         Show this help
`

// Run handles CLI arguments and returns a process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	return run(args, stdout, stderr, executor.System{})
}

func run(args []string, stdout, stderr io.Writer, runner executor.Runner) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return 0
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version", "--version":
		fmt.Fprintln(stdout, "secagent", version)
		return 0
	case "audit":
		flags := flag.NewFlagSet("audit", flag.ContinueOnError)
		flags.SetOutput(stderr)
		flags.Usage = func() { fmt.Fprint(stderr, auditUsage) }
		scope := flags.String("scope", "all", "check scope")
		format := flags.String("format", "markdown", "report format")
		if err := flags.Parse(args[1:]); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if flags.NArg() != 0 || (*format != "markdown" && *format != "text" && *format != "json") {
			fmt.Fprint(stderr, auditUsage)
			return 2
		}
		r, err := audit.Run(context.Background(), *scope, runner)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		if err := report.Render(stdout, r, *format); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if !r.Successful() {
			return 1
		}
		return 0
	default:
		fmt.Fprintf(stderr, "Unknown command %q. Run secagent --help.\n", args[0])
		return 2
	}
}
