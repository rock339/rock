package api

import (
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/rockproxy/rock/web"
)

// uiFS prefers an external UI directory (OpenWrt rock-ui package) and falls
// back to the assets embedded in the binary.
func uiFS(opts Options) fs.FS {
	if opts.UIDir != "" {
		if st, err := os.Stat(filepath.Join(opts.UIDir, "index.html")); err == nil && !st.IsDir() {
			return os.DirFS(opts.UIDir)
		}
	}
	if web.Available() {
		return web.FS()
	}
	return nil
}

func uiPath(opts Options) string {
	if opts.UI && uiFS(opts) != nil {
		return "/ui/"
	}
	return ""
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	fsys := uiFS(s.opts)
	if !s.opts.UI || fsys == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported",
			"this build has no web console (or api.ui is false)", nil)
		return
	}
	if r.URL.Path == "/ui" {
		http.Redirect(w, r, "/ui/", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "the console is read-only", nil)
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, "/ui/")
	if rel == "" {
		rel = "index.html"
	}
	if strings.Contains(rel, "..") {
		writeError(w, http.StatusBadRequest, "invalid_argument", "invalid asset path", nil)
		return
	}
	f, err := fsys.Open(path.Clean(rel))
	if err != nil {
		// Hash routing means everything outside /ui/ assets is unknown.
		writeError(w, http.StatusNotFound, "resource_not_found", "asset not found", nil)
		return
	}
	_ = f.Close()
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	if rel == "index.html" {
		h.Set("Cache-Control", "no-store")
	} else {
		h.Set("Cache-Control", "public, max-age=3600")
	}
	http.StripPrefix("/ui/", http.FileServer(http.FS(fsys))).ServeHTTP(w, r)
}
