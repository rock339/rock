package api

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func requireMethod(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, m := range methods {
		if r.Method == m {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed",
		"method "+r.Method+" is not allowed for "+r.URL.Path, map[string]any{"allowed": methods})
	return false
}

// decodeJSON reads a bounded JSON body. Unknown fields are rejected so typos
// in settings are reported instead of silently ignored.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "a JSON body is required", nil)
		return false
	}
	defer func() { _ = r.Body.Close() }()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "invalid JSON body: "+err.Error(), nil)
		return false
	}
	return true
}

func queryInt(r *http.Request, key string, def int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// pagination parses limit/before/cursor query parameters.
func pagination(r *http.Request) (limit int, before int64, err error) {
	limit = queryInt(r, "limit", 50)
	if limit < 1 || limit > 200 {
		return 0, 0, errors.New("limit must be between 1 and 200")
	}
	raw := r.URL.Query().Get("before")
	if raw == "" {
		raw = r.URL.Query().Get("cursor")
	}
	if raw != "" {
		before, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || before < 0 {
			return 0, 0, errors.New("before/cursor must be a non-negative integer")
		}
	}
	return limit, before, nil
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

func isAllowedSetupPeer(r *http.Request) bool {
	host := clientIP(r)
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// authorizePeer applies the contract rule that dangerous unauthenticated
// endpoints (setup, recovery) must originate from loopback or a private range.
func authorizePeer(w http.ResponseWriter, r *http.Request) bool {
	if isAllowedSetupPeer(r) {
		return true
	}
	// A reverse proxy on loopback is a common deployment; trust the header
	// only when the direct peer is loopback.
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.IsLoopback() {
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				first := strings.TrimSpace(strings.Split(xff, ",")[0])
				if pip := net.ParseIP(first); pip != nil &&
					(pip.IsLoopback() || pip.IsPrivate() || pip.IsLinkLocalUnicast()) {
					return true
				}
			}
		}
	}
	writeError(w, http.StatusForbidden, "permission_denied",
		"this endpoint only accepts requests from loopback or private networks", map[string]any{"client": clientIP(r)})
	return false
}

func unixToRFC3339(sec int64) string {
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}
