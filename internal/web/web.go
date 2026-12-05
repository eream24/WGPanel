// Package web embeds all UI assets into the binary.
package web

import (
        "embed"
        "hash/fnv"
        "io/fs"
        "strconv"
)

// Files contains templates and static assets compiled into the binary.
//
//go:embed templates/*.gohtml static/app.css static/app.js
var Files embed.FS

// AssetsVersion is a short fingerprint of every embedded file. The templates
// append it to the /static/... URLs (?v=...). The static handler sends
// Cache-Control: public, max-age=3600 — without the versioned URL a browser
// kept serving the OLD stylesheet/script for up to an hour after an upgrade,
// which rendered the new templates with stale CSS/JS.
var AssetsVersion = func() string {
        h := fnv.New64a()
        err := fs.WalkDir(Files, ".", func(p string, d fs.DirEntry, err error) error {
                if err != nil {
                        return err
                }
                if d.IsDir() {
                        return nil
                }
                data, err := fs.ReadFile(Files, p)
                if err != nil {
                        return err
                }
                h.Write([]byte(p))
                h.Write(data)
                return nil
        })
        if err != nil {
                return "dev"
        }
        return strconv.FormatUint(h.Sum64(), 36)
}()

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
