//go:build !noui

// Package web embeds the rock web console.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:assets
var assets embed.FS

// Available reports whether this build contains the console.
func Available() bool { return true }

// FS returns the console assets rooted at the asset directory.
func FS() fs.FS {
	sub, err := fs.Sub(assets, "assets")
	if err != nil {
		return assets
	}
	return sub
}
