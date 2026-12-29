package main

import (
	"os"

	"github.com/CrAnish07/Terminal-Security-Agent/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
