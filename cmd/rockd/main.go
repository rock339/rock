package main

import (
	"os"

	"github.com/rockproxy/rock/internal/cli"
)

// rockd is the daemon form; it defaults to /etc/rock/rock.conf.
func main() {
	os.Exit(cli.RunDaemon(os.Args, "/etc/rock/rock.conf"))
}
