package main

import (
	"os"

	"github.com/zoltanf/lpx-cli/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		os.Exit(1)
	}
}
