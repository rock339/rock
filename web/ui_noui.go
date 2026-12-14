//go:build noui

// Package web is a stub in -tags noui builds.
package web

import "io/fs"

// Available reports whether this build contains the console.
func Available() bool { return false }

// FS returns nil because no assets are embedded.
func FS() fs.FS { return nil }
