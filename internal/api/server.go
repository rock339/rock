// Package api implements the api-standardize subset rock exposes in P0.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// Options configures the HTTP listener.
type Options struct {
	Listen                 string
	Secret                 string
	AllowAnonymousLoopback bool
	Version                string
	Started                time.Time
	DatapathStatus         func() string
	ConfigRevision         string
}

type Server struct {
	opts Options
	mux  *http.ServeMux
}

func New(opts Options) *Server {
	if opts.Started.IsZero() {
		opts.Started = time.Now()
	}
	if opts.DatapathStatus == nil {
		opts.DatapathStatus = func() string { return "unavailable" }
	}
	s := &Server{opts: opts, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) routes() {
	s.mux.HandleFunc("/api", s.handleDiscovery)
	s.mux.HandleFunc("/healthz", s.handleHealth)
	s.mux.Handle("/api/v1/health", s.auth(http.HandlerFunc(s.handleHealth)))
	s.mux.Handle("/api/v1/version", s.auth(http.HandlerFunc(s.handleVersion)))
	s.mux.Handle("/api/v1/capabilities", s.auth(http.HandlerFunc(s.handleCapabilities)))
	s.mux.Handle("/api/v1/runtime", s.auth(http.HandlerFunc(s.handleRuntime)))
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "resource_not_found", "no route for "+r.URL.Path, nil)
	})
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opts.Secret == "" {
			if s.opts.AllowAnonymousLoopback && isLoopback(r.RemoteAddr) {
				next.ServeHTTP(w, r)
				return
			}
			writeError(w, http.StatusUnauthorized, "authentication_required", "listener has no secret and anonymous loopback is disabled", nil)
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.opts.Secret)) != 1 {
			writeError(w, http.StatusUnauthorized, "authentication_required", "a valid bearer token is required", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	mode := "token"
	if s.opts.Secret == "" && s.opts.AllowAnonymousLoopback {
		mode = "password"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"api":     "rock",
		"version": s.opts.Version,
		"auth": map[string]any{
			"mode":               mode,
			"setup_required":     false,
			"anonymous_loopback": s.opts.Secret == "" && s.opts.AllowAnonymousLoopback,
		},
		"capabilities": map[string]any{
			"config_write": false,
			"datapath":     s.opts.DatapathStatus(),
			"dns":          false,
			"connections":  false,
			"web_ui":       false,
		},
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"uptime_seconds": int(time.Since(s.opts.Started).Seconds()),
		"version":        s.opts.Version,
		"datapath":       s.opts.DatapathStatus(),
	})
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version": s.opts.Version,
		"api":     "v1",
	})
}

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"config_write":    false,
		"config_revision": s.opts.ConfigRevision,
		"datapath":        s.opts.DatapathStatus(),
		"dns":             false,
		"connections":     false,
		"routing_trace":   true,
	})
}

func (s *Server) handleRuntime(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"generation":     0,
		"datapath":       s.opts.DatapathStatus(),
		"uptime_seconds": int(time.Since(s.opts.Started).Seconds()),
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string, details any) {
	type errBody struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Details any    `json:"details,omitempty"`
	}
	writeJSON(w, status, map[string]any{"error": errBody{Code: code, Message: msg, Details: details}})
}

func isLoopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Serve runs the HTTP server until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.opts.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("api shutdown: %w", err)
		}
		return nil
	case err := <-errCh:
		return err
	}
}
