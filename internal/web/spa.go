package web

import (
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"path"
	"strings"
)

// The panel UI is a Preact app (internal/web/ui), built by Vite into ui/dist
// and compiled into the binary. Every page URL serves the same shell; the app
// then fetches the same URL with Accept: application/json and gets the page's
// data from the handler that used to render HTML. One set of routes, one auth
// and CSRF path.

//go:embed all:ui/dist
var uiFiles embed.FS

var uiDist, _ = fs.Sub(uiFiles, "ui/dist")

func wantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("json: %v", err)
	}
}

// shell is the app's index.html.
func shell(w http.ResponseWriter) {
	b, err := fs.ReadFile(uiDist, "index.html")
	if err != nil {
		http.Error(w, "panel UI missing from this build", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Vary", "Accept")
	w.Write(b)
}

// assets serves the built files. Hashed names never change, so they're cached
// for a year; Vite's build step stores .br and .gz next to each, which are
// sent as-is to browsers that accept them (no compression at runtime).
func assets() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name == "" || name == "index.html" || strings.HasSuffix(name, ".br") || strings.HasSuffix(name, ".gz") {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		if strings.HasPrefix(name, "assets/") {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "public, max-age=86400")
		}
		h.Set("Vary", "Accept-Encoding")
		ae := r.Header.Get("Accept-Encoding")
		for _, enc := range []struct{ token, ext string }{{"br", ".br"}, {"gzip", ".gz"}} {
			if !strings.Contains(ae, enc.token) {
				continue
			}
			if b, err := fs.ReadFile(uiDist, name+enc.ext); err == nil {
				if ct := mimeOf(name); ct != "" {
					h.Set("Content-Type", ct)
				}
				h.Set("Content-Encoding", enc.token)
				w.Write(b)
				return
			}
		}
		http.ServeFileFS(w, r, uiDist, name)
	})
}

func mimeOf(name string) string {
	switch path.Ext(name) {
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".html":
		return "text/html; charset=utf-8"
	}
	return ""
}
