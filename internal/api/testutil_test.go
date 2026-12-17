package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/rockproxy/rock/internal/auth"
	"github.com/rockproxy/rock/internal/store"
)

type testEnv struct {
	t      *testing.T
	srv    *httptest.Server
	st     *store.Store
	api    *Server
	client *http.Client
	token  string
	csrf   string
}

func newEnv(t *testing.T, mutate func(*Options)) *testEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "rock.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	opts := Options{
		Listen:         "127.0.0.1:0",
		Version:        "test",
		DatapathStatus: func() string { return "disabled (test)" },
		Store:          st,
		UI:             true,
		Started:        time.Now(),
	}
	if mutate != nil {
		mutate(&opts)
	}
	s := New(opts)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	return &testEnv{t: t, srv: srv, st: st, api: s, client: &http.Client{Jar: jar, Timeout: 5 * time.Second}}
}

// seedUser creates an account without going through setup.
func (e *testEnv) seedUser(username, password, recovery string) *store.User {
	e.t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		e.t.Fatal(err)
	}
	recHash := ""
	if recovery != "" {
		recHash, err = auth.HashPassword(auth.NormalizeRecoveryCode(recovery))
		if err != nil {
			e.t.Fatal(err)
		}
	}
	u, err := e.st.CreateUser(context.Background(), username, hash, recHash)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *testEnv) do(method, path string, body any, headers map[string]string) (*http.Response, map[string]any) {
	e.t.Helper()
	var rdr io.Reader
	contentType := ""
	switch v := body.(type) {
	case nil:
	case string:
		rdr = bytes.NewBufferString(v)
		contentType = "text/plain"
	case []byte:
		rdr = bytes.NewReader(v)
		contentType = "application/octet-stream"
	default:
		b, err := json.Marshal(v)
		if err != nil {
			e.t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
		contentType = "application/json"
	}
	req, err := http.NewRequest(method, e.srv.URL+path, rdr)
	if err != nil {
		e.t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	var out map[string]any
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if len(raw) > 0 && resp.Header.Get("Content-Type") != "application/yaml; charset=utf-8" {
		_ = json.Unmarshal(raw, &out)
	}
	return resp, out
}

func (e *testEnv) login(username, password string) map[string]any {
	e.t.Helper()
	resp, body := e.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"username": username, "password": password,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("login status = %d body = %v", resp.StatusCode, body)
	}
	if tok, ok := body["token"].(string); ok {
		e.token = tok
	}
	if csrf, ok := body["csrf"].(string); ok {
		e.csrf = csrf
	}
	return body
}

func (e *testEnv) authed(method, path string, body any) (*http.Response, map[string]any) {
	h := map[string]string{}
	if e.token != "" {
		h["Authorization"] = "Bearer " + e.token
	}
	if e.csrf != "" && method != http.MethodGet {
		h["X-CSRF-Token"] = e.csrf
	}
	return e.do(method, path, body, h)
}

func errCode(body map[string]any) string {
	errObj, _ := body["error"].(map[string]any)
	code, _ := errObj["code"].(string)
	return code
}
