package main

import (
	"os"

	"github.com/rockproxy/rock/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args))
}
