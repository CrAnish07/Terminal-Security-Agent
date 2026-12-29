// Package cli handles the secagent command line.
package cli

import (
	"fmt"
	"io"
)

const version = "0.1.0-dev"

const usage = `Usage: secagent [command]

Commands:
  audit       Run Linux security audits (in development)
  help        Show this help
  version     Show the version

Options:
  -h, --help     Show this help
  --version      Show the version
`

// Run handles CLI arguments and returns a process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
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
		fmt.Fprintln(stderr, "Audit commands are not implemented yet.")
		return 1
	default:
		fmt.Fprintf(stderr, "Unknown command %q. Run secagent --help.\n", args[0])
		return 2
	}
}
