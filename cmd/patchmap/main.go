// Command patchmap analyses dependency upgrades for compatibility and security.
package main

import (
	"os"

	"github.com/cookiengineer/patchmap/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
