package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rockproxy/rock/internal/auth"
	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/store"
	"github.com/rockproxy/rock/web"
)

func decodeMap(t *testing.T, r io.Reader) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.NewDecoder(r).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func loginNoJar(t *testing.T, url, user, pass string) (string, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	resp, err := http.Post(url+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d", resp.StatusCode)
	}
	out := decodeMap(t, resp.Body)
	return out["token"].(string), out["csrf"].(string)
}

func compileSource(t *testing.T, src string) *compiler.Artifact {
	t.Helper()
	f, err := config.Parse("t.conf", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Decode([]*config.File{f})
	if err != nil {
		t.Fatal(err)
	}
	art, err := compiler.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return art
}

func TestSetupFlow(t *testing.T) {
	e := newEnv(t, nil)
	_, body := e.do(http.MethodGet, "/api", nil, nil)
	authInfo := body["auth"].(map[string]any)
	if authInfo["setup_required"] != true || authInfo["mode"] != "password" {
		t.Fatalf("discovery = %v", body)
	}
	resp, body := e.do(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "admin", "password": "password123",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup = %d %v", resp.StatusCode, body)
	}
	if body["recovery_code"] == nil || body["token"] == nil {
		t.Fatalf("setup body = %v", body)
	}
	e.token = body["token"].(string)
	e.csrf = body["csrf"].(string)

	_, disc := e.do(http.MethodGet, "/api", nil, nil)
	if disc["auth"].(map[string]any)["setup_required"] != false {
		t.Fatalf("setup still required: %v", disc)
	}
	resp, body = e.do(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "again", "password": "password123",
	}, nil)
	if resp.StatusCode != http.StatusConflict || errCode(body) != "state_conflict" {
		t.Fatalf("second setup = %d %v", resp.StatusCode, body)
	}

	resp, me := e.authed(http.MethodGet, "/api/v1/auth/me", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("me = %d %v", resp.StatusCode, me)
	}
	if me["name"] != "admin" || me["scope"] != "admin" {
		t.Fatalf("me = %v", me)
	}
}

func TestLoginLockoutAndAudit(t *testing.T) {
	e := newEnv(t, nil)
	e.seedUser("admin", "password123", "")
	_ = e.st.SetSetting(context.Background(), keyLoginMaxFailures, "2")

	for i := 0; i < 2; i++ {
		resp, body := e.do(http.MethodPost, "/api/v1/auth/login", map[string]string{
			"username": "admin", "password": "wrong",
		}, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d %v", i, resp.StatusCode, body)
		}
	}
	resp, body := e.do(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": "admin", "password": "password123",
	}, nil)
	if resp.StatusCode != http.StatusTooManyRequests || errCode(body) != "rate_limited" {
		t.Fatalf("locked login = %d %v", resp.StatusCode, body)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("Retry-After missing")
	}
	if err := e.st.ClearFailures(context.Background(), "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	e.login("admin", "password123")

	resp, body = e.authed(http.MethodGet, "/api/v1/audit?limit=10", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("audit = %d %v", resp.StatusCode, body)
	}
	items := body["items"].([]any)
	actions := map[string]bool{}
	for _, it := range items {
		actions[it.(map[string]any)["action"].(string)] = true
	}
	if !actions["auth.login_failed"] || !actions["auth.login"] || !actions["auth.login_locked"] {
		t.Fatalf("audit actions = %v", actions)
	}
	if resp, body := e.authed(http.MethodGet, "/api/v1/audit?limit=0", nil); resp.StatusCode != 400 {
		t.Fatalf("limit=0 = %d %v", resp.StatusCode, body)
	}
}

func TestCookieCSRFAndTokenAuth(t *testing.T) {
	e := newEnv(t, nil)
	e.seedUser("admin", "password123", "")
	body := e.login("admin", "password123")

	// Cookie-authenticated writes need the double-submit CSRF token.
	resp, out := e.do(http.MethodPut, "/api/v1/settings", map[string]any{
		"auth": map[string]any{"login_max_failures": 6},
	}, nil)
	if resp.StatusCode != http.StatusForbidden || errCode(out) != "permission_denied" {
		t.Fatalf("no CSRF = %d %v", resp.StatusCode, out)
	}
	resp, out = e.do(http.MethodPut, "/api/v1/settings", map[string]any{
		"auth": map[string]any{"login_max_failures": 6},
	}, map[string]string{"X-CSRF-Token": body["csrf"].(string)})
	if resp.StatusCode != 200 {
		t.Fatalf("with CSRF = %d %v", resp.StatusCode, out)
	}

	// Bearer session tokens are not cookie-based and need no CSRF header.
	client := &http.Client{Timeout: 5 * time.Second}
	req, _ := http.NewRequest(http.MethodPut, e.srv.URL+"/api/v1/settings",
		strings.NewReader(`{"auth":{"login_max_failures":7}}`))
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("bearer write = %d %s", resp.StatusCode, b)
	}

	resp, out = e.do(http.MethodPut, "/api/v1/settings", []byte("{bad"), map[string]string{
		"Authorization": "Bearer " + e.token,
	})
	if resp.StatusCode != 400 || errCode(out) != "invalid_argument" {
		t.Fatalf("bad json = %d %v", resp.StatusCode, out)
	}
}
func TestTokenScopes(t *testing.T) {
	e := newEnv(t, nil)
	e.seedUser("admin", "password123", "")
	e.login("admin", "password123")

	resp, body := e.authed(http.MethodPost, "/api/v1/tokens", map[string]string{
		"name": "ci", "scope": "read",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create token = %d %v", resp.StatusCode, body)
	}
	token := body["token"].(string)
	if len(token) < 20 {
		t.Fatalf("token = %q", token)
	}
	plain := &http.Client{Timeout: 5e9}
	do := func(method, path string, body io.Reader) (*http.Response, map[string]any) {
		req, _ := http.NewRequest(method, e.srv.URL+path, body)
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := plain.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		raw, _ := io.ReadAll(resp.Body)
		_ = json.Unmarshal(raw, &out)
		return resp, out
	}
	if resp, body := do(http.MethodGet, "/api/v1/settings", nil); resp.StatusCode != 200 {
		t.Fatalf("read token GET = %d %v", resp.StatusCode, body)
	}
	if resp, body := do(http.MethodPut, "/api/v1/settings", strings.NewReader(`{"auth":{"login_max_failures":8}}`)); resp.StatusCode != 403 {
		t.Fatalf("read token PUT = %d %v", resp.StatusCode, body)
	}

	resp, body = e.authed(http.MethodGet, "/api/v1/tokens", nil)
	if resp.StatusCode != 200 || len(body["items"].([]any)) != 1 {
		t.Fatalf("list tokens = %d %v", resp.StatusCode, body)
	}
	id := body["items"].([]any)[0].(map[string]any)["id"].(string)
	if resp, _ := e.authed(http.MethodDelete, "/api/v1/tokens/"+id, nil); resp.StatusCode != 204 {
		t.Fatalf("delete token = %d", resp.StatusCode)
	}
	if resp, _ := do(http.MethodGet, "/api/v1/settings", nil); resp.StatusCode != 401 {
		t.Fatalf("deleted token status = %d", resp.StatusCode)
	}
}

func TestPasswordChangeRevokesOtherSessions(t *testing.T) {
	e := newEnv(t, nil)
	e.seedUser("admin", "password123", "")
	e.login("admin", "password123")
	otherToken, _ := loginNoJar(t, e.srv.URL, "admin", "password123")

	resp, body := e.authed(http.MethodGet, "/api/v1/auth/sessions", nil)
	if resp.StatusCode != 200 || len(body["items"].([]any)) != 2 {
		t.Fatalf("sessions = %d %v", resp.StatusCode, body)
	}
	resp, body = e.authed(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"current_password": "password123", "new_password": "newpassword123",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("password = %d %v", resp.StatusCode, body)
	}
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+otherToken)
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("other session still valid: %d", r2.StatusCode)
	}
	if resp, body := e.do(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": "admin", "password": "newpassword123",
	}, nil); resp.StatusCode != 200 {
		t.Fatalf("new password login = %d %v", resp.StatusCode, body)
	}
}

func TestRecoveryFlow(t *testing.T) {
	e := newEnv(t, nil)
	const code = "ABCD-EFGH-IJKL-MNOP"
	e.seedUser("admin", "password123", code)

	resp, body := e.do(http.MethodPost, "/api/v1/auth/recover", map[string]string{
		"username": "admin", "recovery_code": "abcd efgh ijkl mnop", "new_password": "recovered123",
	}, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("recover = %d %v", resp.StatusCode, body)
	}
	newCode := body["recovery_code"].(string)
	if newCode == "" || newCode == code {
		t.Fatalf("new code = %q", newCode)
	}
	e.login("admin", "recovered123")

	resp, body = e.do(http.MethodPost, "/api/v1/auth/recover", map[string]string{
		"username": "admin", "recovery_code": code, "new_password": "another123",
	}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old code reuse = %d %v", resp.StatusCode, body)
	}
	resp, body = e.authed(http.MethodPost, "/api/v1/auth/recovery-code", map[string]string{
		"password": "recovered123",
	})
	if resp.StatusCode != 200 || body["recovery_code"] == "" {
		t.Fatalf("rotate = %d %v", resp.StatusCode, body)
	}
}

func TestSettingsUpdate(t *testing.T) {
	e := newEnv(t, nil)
	e.seedUser("admin", "password123", "")
	e.login("admin", "password123")

	resp, body := e.authed(http.MethodGet, "/api/v1/settings", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("get = %d %v", resp.StatusCode, body)
	}
	authView := body["auth"].(map[string]any)
	if authView["login_max_failures"].(float64) != 5 {
		t.Fatalf("defaults = %v", body)
	}
	resp, body = e.authed(http.MethodPut, "/api/v1/settings", map[string]any{
		"auth": map[string]any{"login_max_failures": 7, "lockout_seconds": 60, "session_ttl_hours": 24},
	})
	if resp.StatusCode != 200 {
		t.Fatalf("put = %d %v", resp.StatusCode, body)
	}
	if body["auth"].(map[string]any)["login_max_failures"].(float64) != 7 {
		t.Fatalf("updated = %v", body)
	}
	if resp, body := e.authed(http.MethodPut, "/api/v1/settings", map[string]any{
		"auth": map[string]any{"login_max_failures": 0},
	}); resp.StatusCode != 422 || errCode(body) != "validation_failed" {
		t.Fatalf("invalid max = %d %v", resp.StatusCode, body)
	}
	resp, body = e.authed(http.MethodPut, "/api/v1/settings", map[string]any{
		"groups": []map[string]any{{"name": "proxy", "members": []string{"direct"}, "policy": "min"}},
	})
	if resp.StatusCode != 200 {
		t.Fatalf("groups = %d %v", resp.StatusCode, body)
	}
	if len(body["restart_required"].([]any)) == 0 {
		t.Fatalf("restart_required = %v", body)
	}
	if resp, body := e.authed(http.MethodPut, "/api/v1/settings", map[string]any{
		"groups": []map[string]any{{"name": "proxy", "members": []string{"direct"}, "policy": "min_avg10"}},
	}); resp.StatusCode != 200 {
		t.Fatalf("min_avg10 groups = %d %v", resp.StatusCode, body)
	}
	if resp, body := e.authed(http.MethodPut, "/api/v1/settings", map[string]any{
		"groups": []map[string]any{{"name": "proxy", "members": []string{"a"}, "policy": "nope"}},
	}); resp.StatusCode != 422 {
		t.Fatalf("bad policy = %d %v", resp.StatusCode, body)
	}
	if resp, body := e.authed(http.MethodPut, "/api/v1/settings", map[string]any{
		"dns": map[string]any{"upstreams": map[string]string{"bad": "gopher://x"}},
	}); resp.StatusCode != 422 {
		t.Fatalf("bad upstream = %d %v", resp.StatusCode, body)
	}
}

func TestConfigSourcesAndOperations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rock.conf")
	if err := os.WriteFile(path, []byte("routing { fallback: direct }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	revision := "rev1"
	var reloadCalls int
	e := newEnv(t, func(o *Options) {
		o.UI = false
		o.ConfigPath = path
		o.ConfigWrite = true
		o.Revision = func() string { return revision }
		o.ValidateConfig = func(content string) error {
			if !strings.Contains(content, "routing") {
				return errTestInvalidConfig
			}
			return nil
		}
		o.WriteConfig = func(content string) error {
			if err := o.ValidateConfig(content); err != nil {
				return err
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				return err
			}
			revision = "rev2"
			return nil
		}
		o.Reload = func() error {
			reloadCalls++
			revision = "rev3"
			return nil
		}
	})
	e.seedUser("admin", "password123", "")
	e.login("admin", "password123")

	resp, body := e.authed(http.MethodGet, "/api/v1/config", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("get config = %d %v", resp.StatusCode, body)
	}
	sources := body["sources"].([]any)
	if !strings.Contains(sources[0].(map[string]any)["content"].(string), "routing") {
		t.Fatalf("sources = %v", sources)
	}
	authH := map[string]string{"Authorization": "Bearer " + e.token}
	if resp, body := e.do(http.MethodPut, "/api/v1/config/sources/main", "routing { fallback: direct }", authH); resp.StatusCode != 409 {
		t.Fatalf("missing If-Match = %d %v", resp.StatusCode, body)
	}
	authH["If-Match"] = "old"
	if resp, body := e.do(http.MethodPut, "/api/v1/config/sources/main", "routing { fallback: direct }", authH); resp.StatusCode != 409 {
		t.Fatalf("stale If-Match = %d %v", resp.StatusCode, body)
	}
	authH["If-Match"] = "rev1"
	resp, body = e.do(http.MethodPut, "/api/v1/config/sources/main", "routing { fallback: direct }\n# new\n", authH)
	if resp.StatusCode != 200 || body["revision"] != "rev2" {
		t.Fatalf("write = %d %v", resp.StatusCode, body)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "# new") {
		t.Fatalf("file = %s", data)
	}
	authH["If-Match"] = "rev2"
	if resp, body := e.do(http.MethodPut, "/api/v1/config/sources/main", "nonsense", authH); resp.StatusCode != 422 {
		t.Fatalf("invalid write = %d %v", resp.StatusCode, body)
	}

	resp, body = e.authed(http.MethodPost, "/api/v1/config/validate", map[string]string{"content": "routing { fallback: direct }"})
	if resp.StatusCode != 200 || body["valid"] != true {
		t.Fatalf("validate = %d %v", resp.StatusCode, body)
	}
	if resp, body := e.authed(http.MethodPost, "/api/v1/config/validate", map[string]string{"content": "nope"}); resp.StatusCode != 422 {
		t.Fatalf("invalid validate = %d %v", resp.StatusCode, body)
	}
	resp, body = e.authed(http.MethodPost, "/api/v1/operations/reload", nil)
	if resp.StatusCode != 200 || body["status"] != "done" || reloadCalls != 1 {
		t.Fatalf("reload = %d %v", resp.StatusCode, body)
	}
	opID := body["id"].(string)
	if resp, body := e.authed(http.MethodGet, "/api/v1/operations/"+opID, nil); resp.StatusCode != 200 {
		t.Fatalf("operation = %d %v", resp.StatusCode, body)
	}
	if resp, _ := e.authed(http.MethodGet, "/api/v1/operations/nope", nil); resp.StatusCode != 404 {
		t.Fatalf("operation missing = %d", resp.StatusCode)
	}
}

func TestConfigWriteDisabled(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.ConfigPath = filepath.Join(t.TempDir(), "rock.conf")
		o.ConfigWrite = false
	})
	e.seedUser("admin", "password123", "")
	e.login("admin", "password123")
	resp, body := e.do(http.MethodPut, "/api/v1/config/sources/main", "routing { fallback: direct }", map[string]string{
		"Authorization": "Bearer " + e.token,
		"If-Match":      "x",
	})
	if resp.StatusCode != http.StatusForbidden || errCode(body) != "permission_denied" {
		t.Fatalf("write disabled = %d %v", resp.StatusCode, body)
	}
}

func TestRulesAndTrace(t *testing.T) {
	art := compileSource(t, `
routing {
  dip(1.2.3.0/24) -> block
  fallback: direct
}
`)
	e := newEnv(t, func(o *Options) { o.Artifact = func() *compiler.Artifact { return art } })
	e.seedUser("admin", "password123", "")
	e.login("admin", "password123")
	resp, body := e.authed(http.MethodGet, "/api/v1/rules", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("rules = %d %v", resp.StatusCode, body)
	}
	rules := body["rules"].([]any)
	if len(rules) == 0 || rules[0].(map[string]any)["type"] != "dip" {
		t.Fatalf("rules = %v", rules)
	}
	resp, body = e.authed(http.MethodPost, "/api/v1/routing/trace", map[string]any{
		"sip": "10.0.0.1", "dip": "1.2.3.4", "dport": 443, "proto": "tcp",
	})
	if resp.StatusCode != 200 || body["outbound"] != "block" || body["matched"] != true {
		t.Fatalf("trace = %d %v", resp.StatusCode, body)
	}
	if resp, body := e.authed(http.MethodPost, "/api/v1/routing/trace", map[string]any{
		"sip": "nope", "dip": "1.2.3.4",
	}); resp.StatusCode != 400 {
		t.Fatalf("bad trace = %d %v", resp.StatusCode, body)
	}
}

func TestMethodAndCapabilityErrors(t *testing.T) {
	e := newEnv(t, nil)
	e.seedUser("admin", "password123", "")
	e.login("admin", "password123")
	resp, body := e.authed(http.MethodPatch, "/api/v1/health", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed || errCode(body) != "method_not_allowed" {
		t.Fatalf("patch = %d %v", resp.StatusCode, body)
	}
	if resp, body := e.authed(http.MethodGet, "/api/v1/connections", nil); resp.StatusCode != http.StatusNotImplemented ||
		errCode(body) != "capability_not_supported" {
		t.Fatalf("connections = %d %v", resp.StatusCode, body)
	}
}

func TestOpenAPIAndUIAssets(t *testing.T) {
	if !web.Available() {
		t.Skip("noui build has no console assets")
	}
	e := newEnv(t, nil)
	e.seedUser("admin", "password123", "")
	e.login("admin", "password123")
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/openapi.yaml", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "openapi:") {
		t.Fatalf("openapi = %d %s", resp.StatusCode, raw)
	}
	resp, body := e.do(http.MethodGet, "/ui/", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("ui = %d %v", resp.StatusCode, body)
	}
	if resp, _ := e.do(http.MethodGet, "/ui/missing.js", nil, nil); resp.StatusCode != 404 {
		t.Fatalf("missing asset = %d", resp.StatusCode)
	}
	noUI := newEnv(t, func(o *Options) { o.UI = false })
	if resp, body := noUI.do(http.MethodGet, "/ui/", nil, nil); resp.StatusCode != 501 || errCode(body) != "capability_not_supported" {
		t.Fatalf("noui = %d %v", resp.StatusCode, body)
	}
}

func TestSessionCookieSecureOnTLS(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "rock.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	hash, _ := auth.HashPassword("password123")
	if _, err := st.CreateUser(context.Background(), "admin", hash, ""); err != nil {
		t.Fatal(err)
	}
	s := New(Options{Store: st, Version: "test", Started: time.Now()})
	srv := httptest.NewTLSServer(s.Handler())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client := srv.Client()
	client.Jar = jar
	body := strings.NewReader(`{"username":"admin","password":"password123"}`)
	resp, err := client.Post(srv.URL+"/api/v1/auth/login", "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("login = %d", resp.StatusCode)
	}
	found := false
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie && c.Secure && c.HttpOnly {
			found = true
		}
	}
	if !found {
		t.Fatalf("rock_session cookie is not Secure+HttpOnly: %v", resp.Cookies())
	}
}

func TestExternalUIDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>external-rock-ui</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(o *Options) { o.UIDir = dir })
	resp, err := http.Get(e.srv.URL + "/ui/")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "external-rock-ui") {
		t.Fatalf("external ui = %d %s", resp.StatusCode, raw)
	}
	_, disc := e.do(http.MethodGet, "/api", nil, nil)
	if disc["capabilities"].(map[string]any)["web_ui"] != true {
		t.Fatalf("capabilities = %v", disc["capabilities"])
	}
}

func TestSetupPeerRestriction(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:1234":   true,
		"192.168.1.2:1234": true,
		"10.0.0.2:1234":    true,
		"[fe80::1]:1234":   true,
		"8.8.8.8:1234":     false,
	}
	for addr, want := range cases {
		r, _ := http.NewRequest(http.MethodPost, "/api/v1/auth/setup", nil)
		r.RemoteAddr = addr
		if got := isAllowedSetupPeer(r); got != want {
			t.Errorf("%s = %v, want %v", addr, got, want)
		}
	}
}

var errTestInvalidConfig = errors.New("invalid config")
