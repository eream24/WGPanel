// Package web embeds all UI assets into the binary.
package web

import (
	"embed"
	"io/fs"
)

// Files contains templates and static assets compiled into the binary.
//
//go:embed templates/*.gohtml static/app.css static/app.js
var Files embed.FS

// Templates returns the template directory FS.
func Templates() fs.FS {
	sub, err := fs.Sub(Files, "templates")
	if err != nil {
		panic(err)
	}
	return sub
}

// Static returns the static assets FS.
func Static() fs.FS {
	sub, err := fs.Sub(Files, "static")
	if err != nil {
		panic(err)
	}
	return sub
}
