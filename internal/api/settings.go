package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"sort"
	"strconv"

	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/dns"
)

const (
	keyLoginMaxFailures = "auth.login_max_failures"
	keyLockoutSeconds   = "auth.lockout_seconds"
	keySessionTTLHours  = "auth.session_ttl_hours"
	keyDNSUpstreams     = "dns.upstreams"
	keyGroups           = "outbound.groups"
)

// AuthSettings are the tunable login/session limits.
type AuthSettings struct {
	LoginMaxFailures int `json:"login_max_failures"`
	LockoutSeconds   int `json:"lockout_seconds"`
	SessionTTLHours  int `json:"session_ttl_hours"`
}

// DNSSettings holds the runtime upstream override.
type DNSSettings struct {
	Upstreams map[string]string `json:"upstreams"`
}

// GroupSetting is an editable outbound group.
type GroupSetting struct {
	Name    string   `json:"name"`
	Members []string `json:"members"`
	Policy  string   `json:"policy"`
}

// SettingsView is the GET /api/v1/settings body.
type SettingsView struct {
	Auth            AuthSettings   `json:"auth"`
	DNS             DNSSettings    `json:"dns"`
	Groups          []GroupSetting `json:"groups"`
	RestartRequired []string       `json:"restart_required"`
}

type settingsUpdate struct {
	Auth *struct {
		LoginMaxFailures *int `json:"login_max_failures"`
		LockoutSeconds   *int `json:"lockout_seconds"`
		SessionTTLHours  *int `json:"session_ttl_hours"`
	} `json:"auth"`
	DNS *struct {
		Upstreams *map[string]string `json:"upstreams"`
	} `json:"dns"`
	Groups *[]GroupSetting `json:"groups"`
}

func defaultAuthSettings() AuthSettings {
	return AuthSettings{LoginMaxFailures: 5, LockoutSeconds: 300, SessionTTLHours: 12}
}

func (s *Server) loadSettings(ctx context.Context) SettingsView {
	view := SettingsView{
		Auth:            defaultAuthSettings(),
		DNS:             DNSSettings{Upstreams: map[string]string{}},
		Groups:          []GroupSetting{},
		RestartRequired: []string{},
	}
	if s.opts.Store == nil {
		if s.opts.DNSUpstreams != nil {
			view.DNS.Upstreams = s.opts.DNSUpstreams()
		}
		if s.opts.Groups != nil {
			view.Groups = groupsFromConfig(s.opts.Groups())
		}
		return view
	}
	all, err := s.opts.Store.Settings(ctx)
	if err != nil {
		return view
	}
	if raw, ok := all[keyLoginMaxFailures]; ok {
		if n, err := strconv.Atoi(raw); err == nil {
			view.Auth.LoginMaxFailures = n
		}
	}
	if raw, ok := all[keyLockoutSeconds]; ok {
		if n, err := strconv.Atoi(raw); err == nil {
			view.Auth.LockoutSeconds = n
		}
	}
	if raw, ok := all[keySessionTTLHours]; ok {
		if n, err := strconv.Atoi(raw); err == nil {
			view.Auth.SessionTTLHours = n
		}
	}
	if raw, ok := all[keyDNSUpstreams]; ok {
		_ = json.Unmarshal([]byte(raw), &view.DNS.Upstreams)
	}
	if view.DNS.Upstreams == nil {
		view.DNS.Upstreams = map[string]string{}
	}
	if len(view.DNS.Upstreams) == 0 && s.opts.DNSUpstreams != nil {
		view.DNS.Upstreams = s.opts.DNSUpstreams()
	}
	if raw, ok := all[keyGroups]; ok {
		_ = json.Unmarshal([]byte(raw), &view.Groups)
	}
	if len(view.Groups) == 0 && s.opts.Groups != nil {
		view.Groups = groupsFromConfig(s.opts.Groups())
	}
	if view.Groups == nil {
		view.Groups = []GroupSetting{}
	}
	if len(view.Groups) > 0 && s.opts.Groups != nil && !reflect.DeepEqual(view.Groups, groupsFromConfig(s.opts.Groups())) {
		view.RestartRequired = append(view.RestartRequired,
			"outbound groups differ from the running router; restart required")
	}
	return view
}

func groupsFromConfig(in []config.Group) []GroupSetting {
	out := make([]GroupSetting, 0, len(in))
	for _, g := range in {
		out = append(out, GroupSetting{Name: g.Name, Members: append([]string(nil), g.Members...), Policy: g.Policy})
	}
	return out
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		view := s.loadSettings(r.Context())
		writeJSON(w, http.StatusOK, view)
	case http.MethodPut:
		if !requireScope(w, r, scopeWrite) {
			return
		}
		if s.opts.Store == nil {
			writeError(w, http.StatusNotImplemented, "capability_not_supported", "settings need the account store", nil)
			return
		}
		s.updateSettings(w, r)
	default:
		requireMethod(w, r, http.MethodGet, http.MethodPut)
	}
}

func (s *Server) updateSettings(w http.ResponseWriter, r *http.Request) {
	var body settingsUpdate
	if !decodeJSON(w, r, &body) {
		return
	}
	view := s.loadSettings(r.Context())
	restart := []string{}
	changed := []string{}

	if body.Auth != nil {
		if body.Auth.LoginMaxFailures != nil {
			if *body.Auth.LoginMaxFailures < 1 || *body.Auth.LoginMaxFailures > 100 {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed",
					"auth.login_max_failures must be between 1 and 100", nil)
				return
			}
			view.Auth.LoginMaxFailures = *body.Auth.LoginMaxFailures
			changed = append(changed, keyLoginMaxFailures)
		}
		if body.Auth.LockoutSeconds != nil {
			if *body.Auth.LockoutSeconds < 0 || *body.Auth.LockoutSeconds > 86400 {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed",
					"auth.lockout_seconds must be between 0 and 86400", nil)
				return
			}
			view.Auth.LockoutSeconds = *body.Auth.LockoutSeconds
			changed = append(changed, keyLockoutSeconds)
		}
		if body.Auth.SessionTTLHours != nil {
			if *body.Auth.SessionTTLHours < 1 || *body.Auth.SessionTTLHours > 720 {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed",
					"auth.session_ttl_hours must be between 1 and 720", nil)
				return
			}
			view.Auth.SessionTTLHours = *body.Auth.SessionTTLHours
			changed = append(changed, keySessionTTLHours)
		}
	}

	if body.DNS != nil && body.DNS.Upstreams != nil {
		next := map[string]string{}
		for name, raw := range *body.DNS.Upstreams {
			if !upstreamNamePattern.MatchString(name) {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed",
					"dns upstream name "+strconv.Quote(name)+" must match [a-zA-Z0-9_.-]{1,64}", nil)
				return
			}
			up, err := dns.NewUpstream(name, raw)
			if err != nil {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error(), nil)
				return
			}
			_ = up.Close()
			next[name] = raw
		}
		if s.opts.DNS != nil {
			if routing := s.opts.DNS.CurrentRouting(); routing != nil {
				var missing []string
				for name := range routing.Referenced() {
					if name == "asis" {
						continue
					}
					if _, ok := next[name]; !ok {
						missing = append(missing, name)
					}
				}
				if len(missing) > 0 {
					sort.Strings(missing)
					writeError(w, http.StatusUnprocessableEntity, "validation_failed",
						"dns routing still references upstreams that would disappear",
						map[string]any{"missing": missing})
					return
				}
			}
		}
		if s.opts.DNS != nil {
			if err := s.opts.DNS.SetUpstreams(next); err != nil {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error(), nil)
				return
			}
		}
		view.DNS.Upstreams = next
		changed = append(changed, keyDNSUpstreams)
	}

	if body.Groups != nil {
		groups := *body.Groups
		known := map[string]bool{"direct": true, "block": true, "must_direct": true}
		if s.opts.Artifact != nil {
			if art := s.opts.Artifact(); art != nil {
				for name := range art.Outbounds {
					known[name] = true
				}
			}
		}
		for _, g := range groups {
			known[g.Name] = true
		}
		seen := map[string]bool{}
		for _, g := range groups {
			if !upstreamNamePattern.MatchString(g.Name) {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed",
					"group name "+strconv.Quote(g.Name)+" is invalid", nil)
				return
			}
			if seen[g.Name] {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed",
					"duplicate group name "+strconv.Quote(g.Name), nil)
				return
			}
			seen[g.Name] = true
			if len(g.Members) == 0 {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed",
					"group "+strconv.Quote(g.Name)+" needs at least one member", nil)
				return
			}
			var unknown []string
			for _, m := range g.Members {
				if !known[m] {
					unknown = append(unknown, m)
				}
			}
			if len(unknown) > 0 {
				writeError(w, http.StatusUnprocessableEntity, "validation_failed",
					"group "+strconv.Quote(g.Name)+" references unknown members",
					map[string]any{"members": unknown})
				return
			}
			switch g.Policy {
			case "select", "fixed", "min", "min_moving_avg", "random":
			default:
				writeError(w, http.StatusUnprocessableEntity, "validation_failed",
					"group "+strconv.Quote(g.Name)+" has an unsupported policy",
					map[string]any{"policy": g.Policy, "allowed": []string{"select", "fixed", "min", "min_moving_avg", "random"}})
				return
			}
		}
		view.Groups = groups
		restart = append(restart, "outbound groups are applied on the next reload/restart")
		changed = append(changed, keyGroups)
	}

	for _, key := range changed {
		var raw string
		switch key {
		case keyLoginMaxFailures:
			raw = strconv.Itoa(view.Auth.LoginMaxFailures)
		case keyLockoutSeconds:
			raw = strconv.Itoa(view.Auth.LockoutSeconds)
		case keySessionTTLHours:
			raw = strconv.Itoa(view.Auth.SessionTTLHours)
		case keyDNSUpstreams:
			b, _ := json.Marshal(view.DNS.Upstreams)
			raw = string(b)
		case keyGroups:
			b, _ := json.Marshal(view.Groups)
			raw = string(b)
		}
		if err := s.opts.Store.SetSetting(r.Context(), key, raw); err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
			return
		}
	}
	p := principalFrom(r)
	s.audit(r, p.Name, "settings.update", "settings", fmt.Sprintf("changed %v", changed))
	s.events.Publish("settings.update", map[string]any{"keys": changed, "by": p.Name})
	view.RestartRequired = restart
	writeJSON(w, http.StatusOK, view)
}

var upstreamNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
