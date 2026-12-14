// Package api implements the api-standardize subset rock exposes.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/dns"
	"github.com/rockproxy/rock/internal/store"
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

	// Store enables accounts, sessions, audit and settings. When nil the
	// server keeps the P0 token-only behaviour.
	Store *store.Store
	// Revision returns the live config revision (after reloads).
	Revision func() string
	// ConfigWrite enables PUT /api/v1/config/sources/{id}.
	ConfigWrite bool
	// UI enables the embedded web console.
	UI bool
	// UIDir serves the console from an external directory (OpenWrt rock-ui).
	UIDir string
	// ConfigPath is the primary config file shown by the config endpoints.
	ConfigPath string
	// Artifact returns the live compiled policy for /rules and /routing/trace.
	Artifact func() *compiler.Artifact
	// Runtime returns extra fields merged into GET /api/v1/runtime.
	Runtime func() map[string]any
	// Reload re-reads and applies the config, returning the new revision.
	Reload func() error
	// ValidateConfig checks a config body without applying it.
	ValidateConfig func(content string) error
	// WriteConfig writes, validates and applies a config body.
	WriteConfig func(content string) error
	// DNS is the live DNS handler, when one is running.
	DNS *dns.Handler
	// DNSUpstreams returns the configured upstream URLs.
	DNSUpstreams func() map[string]string
	// Groups returns the configured outbound groups.
	Groups func() []config.Group
	// Connections returns the live connection table, when available.
	Connections func() []map[string]any
	// Stats returns datapath counters (0 when the datapath is unavailable).
	Stats func() map[uint32]uint64
}

type Server struct {
	opts   Options
	mux    *http.ServeMux
	events *Bus
	logs   *LogHub
	dnslog *DNSLog

	opMu   sync.Mutex
	lastOp *Operation
}

type Operation struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Status    string `json:"status"`
	Error     string `json:"error,omitempty"`
	Revision  string `json:"revision,omitempty"`
	StartedAt int64  `json:"started_at"`
	EndedAt   int64  `json:"ended_at,omitempty"`
}

func New(opts Options) *Server {
	if opts.Started.IsZero() {
		opts.Started = time.Now()
	}
	if opts.DatapathStatus == nil {
		opts.DatapathStatus = func() string { return "unavailable" }
	}
	s := &Server{
		opts:   opts,
		mux:    http.NewServeMux(),
		events: NewBus(),
		logs:   NewLogHub(512),
		dnslog: NewDNSLog(4096),
	}
	if s.opts.DNS != nil {
		s.opts.DNS.OnQuery = s.RecordDNS
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler { return s.mux }

// Events exposes the event bus so the CLI can publish lifecycle events.
func (s *Server) Events() *Bus { return s.events }

// SetDNS attaches the live DNS handler after the dataplane is up.
func (s *Server) SetDNS(h *dns.Handler) {
	s.opts.DNS = h
	if h != nil {
		h.OnQuery = s.RecordDNS
	}
}

// Logs returns the log hub; the CLI tees the standard logger into it.
func (s *Server) Logs() *LogHub { return s.logs }

// Logf appends one line to the log stream.
func (s *Server) Logf(level, format string, args ...any) {
	s.logs.Add(level, fmt.Sprintf(format, args...))
}

func (s *Server) routes() {
	// Public endpoints.
	s.mux.HandleFunc("/api", s.handleDiscovery)
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/api/openapi.yaml", s.handleOpenAPI)
	s.mux.HandleFunc("/api/v1/auth/setup", s.handleAuthSetup)
	s.mux.HandleFunc("/api/v1/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("/api/v1/auth/recover", s.handleAuthRecover)

	// Authenticated endpoints.
	s.protect(scopeRead, "/api/v1/health", s.handleHealth)
	s.protect(scopeRead, "/api/v1/version", s.handleVersion)
	s.protect(scopeRead, "/api/v1/capabilities", s.handleCapabilities)
	s.protect(scopeRead, "/api/v1/runtime", s.handleRuntime)
	s.protect(scopeRead, "/api/v1/runtime/memory", s.handleRuntimeMemory)
	s.protect(scopeRead, "/api/v1/runtime/outbounds", s.handleRuntimeOutbounds)
	s.protect(scopeRead, "/api/v1/datapath", s.handleDatapath)

	s.protect(scopeRead, "/api/v1/config", s.handleConfig)
	s.protect(scopeRead, "/api/v1/config/sources/{id}", s.handleConfigSource)
	s.protect(scopeWrite, "/api/v1/config/validate", s.handleConfigValidate)
	s.protect(scopeWrite, "/api/v1/operations/reload", s.handleReload)
	s.protect(scopeRead, "/api/v1/operations/{id}", s.handleOperation)

	s.protect(scopeRead, "/api/v1/rules", s.handleRules)
	s.protect(scopeRead, "/api/v1/routing/trace", s.handleTrace)
	s.protect(scopeRead, "/api/v1/connections", s.handleConnections)
	s.protect(scopeWrite, "/api/v1/connections/{id}", s.handleConnectionClose)
	s.protect(scopeRead, "/api/v1/flows", s.handleFlows)

	s.protect(scopeRead, "/api/v1/dns/cache", s.handleDNSCache)
	s.protect(scopeWrite, "/api/v1/dns/query", s.handleDNSQuery)
	s.protect(scopeRead, "/api/v1/dns/log", s.handleDNSLog)
	s.protect(scopeRead, "/api/v1/dns/upstreams", s.handleDNSUpstreams)

	s.protect(scopeRead, "/api/v1/audit", s.handleAudit)
	s.protect(scopeRead, "/api/v1/events", s.handleEvents)
	s.protect(scopeRead, "/api/v1/logs", s.handleLogs)

	s.protect(scopeRead, "/api/v1/settings", s.handleSettings)
	s.protect(scopeRead, "/api/v1/tokens", s.handleTokens)
	s.protect(scopeWrite, "/api/v1/tokens/{id}", s.handleTokenDelete)
	s.protect(scopeRead, "/api/v1/auth/me", s.handleAuthMe)
	s.protect(scopeWrite, "/api/v1/auth/logout", s.handleAuthLogout)
	s.protect(scopeWrite, "/api/v1/auth/password", s.handleAuthPassword)
	s.protect(scopeWrite, "/api/v1/auth/recovery-code", s.handleAuthRecoveryCode)
	s.protect(scopeRead, "/api/v1/auth/sessions", s.handleAuthSessions)
	s.protect(scopeWrite, "/api/v1/auth/sessions/{id}", s.handleAuthSessionDelete)

	s.mux.HandleFunc("/ui", s.handleUI)
	s.mux.HandleFunc("/ui/", s.handleUI)

	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && s.opts.UI && uiFS(s.opts) != nil {
			http.Redirect(w, r, "/ui/", http.StatusSeeOther)
			return
		}
		writeError(w, http.StatusNotFound, "resource_not_found", "no route for "+r.URL.Path, nil)
	})
}

func (s *Server) protect(min Scope, pattern string, h http.HandlerFunc) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		if p.Scope < min {
			writeError(w, http.StatusForbidden, "permission_denied",
				"this token scope cannot perform the request", map[string]any{"scope": p.Scope.String(), "required": min.String()})
			return
		}
		if p.ViaCookie && isMutating(r.Method) {
			csrf := r.Header.Get("X-CSRF-Token")
			if subtle.ConstantTimeCompare([]byte(csrf), []byte(p.CSRF)) != 1 {
				writeError(w, http.StatusForbidden, "permission_denied",
					"CSRF token missing or invalid", map[string]any{"header": "X-CSRF-Token", "cookie": csrfCookie})
				return
			}
		}
		h(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

type principalKey struct{}

func principalFrom(r *http.Request) *Principal {
	p, _ := r.Context().Value(principalKey{}).(*Principal)
	return p
}

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	setupRequired := false
	if s.opts.Store != nil {
		if n, err := s.opts.Store.UserCount(r.Context()); err == nil {
			setupRequired = n == 0
		}
	}
	mode := "open"
	switch {
	case s.opts.Store != nil:
		mode = "password"
	case s.opts.Secret != "":
		mode = "token"
	case !s.opts.AllowAnonymousLoopback:
		mode = "token"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"api":     "rock",
		"version": s.opts.Version,
		"auth": map[string]any{
			"mode":               mode,
			"setup_required":     setupRequired,
			"anonymous_loopback": s.opts.Secret == "" && s.opts.AllowAnonymousLoopback && s.opts.Store == nil,
			"session_cookie":     sessionCookie,
			"csrf_header":        "X-CSRF-Token",
			"login_path":         "/api/v1/auth/login",
			"setup_path":         "/api/v1/auth/setup",
		},
		"capabilities": s.capabilities(),
		"docs": map[string]any{
			"openapi": "/api/openapi.yaml",
			"ui":      uiPath(s.opts),
		},
	})
}

func (s *Server) capabilities() map[string]any {
	return map[string]any{
		"config_write":   s.opts.ConfigWrite,
		"config_sources": s.opts.ConfigPath != "",
		"datapath":       s.opts.DatapathStatus(),
		"dns":            s.opts.DNS != nil,
		"connections":    s.opts.Connections != nil,
		"audit":          s.opts.Store != nil,
		"accounts":       s.opts.Store != nil,
		"tokens":         s.opts.Store != nil,
		"settings":       s.opts.Store != nil,
		"events":         true,
		"logs":           true,
		"routing_trace":  s.opts.Artifact != nil,
		"web_ui":         s.opts.UI && uiFS(s.opts) != nil,
		"fakeip":         false,
	}
}

func (s *Server) revision() string {
	if s.opts.Revision != nil {
		return s.opts.Revision()
	}
	return s.opts.ConfigRevision
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"uptime_seconds": int(time.Since(s.opts.Started).Seconds()),
		"version":        s.opts.Version,
		"datapath":       s.opts.DatapathStatus(),
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"uptime_seconds": int(time.Since(s.opts.Started).Seconds()),
		"version":        s.opts.Version,
		"datapath":       s.opts.DatapathStatus(),
		"revision":       s.revision(),
	})
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":  s.opts.Version,
		"api":      "v1",
		"revision": s.revision(),
	})
}

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	caps := s.capabilities()
	caps["config_revision"] = s.revision()
	writeJSON(w, http.StatusOK, caps)
}

func (s *Server) handleRuntime(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	out := map[string]any{
		"generation":     0,
		"datapath":       s.opts.DatapathStatus(),
		"uptime_seconds": int(time.Since(s.opts.Started).Seconds()),
		"revision":       s.revision(),
		"version":        s.opts.Version,
	}
	if s.opts.Runtime != nil {
		for k, v := range s.opts.Runtime() {
			out[k] = v
		}
	}
	if s.opts.DNS != nil {
		out["dns_cache_entries"] = s.opts.DNS.Cache.Len()
		out["dns_upstreams"] = s.opts.DNS.UpstreamSnapshot()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRuntimeMemory(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, memoryStats())
}

func (s *Server) handleRuntimeOutbounds(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": s.outboundItems()})
}

func (s *Server) handleDatapath(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     s.opts.DatapathStatus(),
		"revision":   s.revision(),
		"generation": 0,
		"stats":      s.datapathStats(),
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

func isMutating(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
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
