package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func newTestServer() *httptest.Server {
	s := New(Options{
		Listen:         "127.0.0.1:0",
		Secret:         "s3cret",
		Version:        "test",
		DatapathStatus: func() string { return "unavailable" },
	})
	return httptest.NewServer(s.Handler())
}

func get(t *testing.T, url, token string) (*http.Response, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	return resp, body
}

func TestDiscoveryIsPublic(t *testing.T) {
	srv := newTestServer()
	defer srv.Close()
	resp, body := get(t, srv.URL+"/api", "")
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body["api"] != "rock" {
		t.Fatalf("body = %v", body)
	}
}

func TestHealthRequiresToken(t *testing.T) {
	srv := newTestServer()
	defer srv.Close()
	resp, body := get(t, srv.URL+"/api/v1/health", "")
	if resp.StatusCode != 401 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	errObj, _ := body["error"].(map[string]any)
	if errObj["code"] != "authentication_required" {
		t.Fatalf("body = %v", body)
	}
}

func TestHealthWithToken(t *testing.T) {
	srv := newTestServer()
	defer srv.Close()
	resp, body := get(t, srv.URL+"/api/v1/health", "s3cret")
	if resp.StatusCode != 200 || body["status"] != "ok" {
		t.Fatalf("status = %d body = %v", resp.StatusCode, body)
	}
	if body["datapath"] != "unavailable" {
		t.Fatalf("datapath = %v", body["datapath"])
	}
}

func TestWrongToken(t *testing.T) {
	srv := newTestServer()
	defer srv.Close()
	resp, _ := get(t, srv.URL+"/api/v1/version", "nope")
	if resp.StatusCode != 401 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

func TestUnknownRouteJSON(t *testing.T) {
	srv := newTestServer()
	defer srv.Close()
	resp, body := get(t, srv.URL+"/nope", "")
	if resp.StatusCode != 404 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	errObj, _ := body["error"].(map[string]any)
	if errObj["code"] != "resource_not_found" {
		t.Fatalf("body = %v", body)
	}
}

func TestHealthzIsPublic(t *testing.T) {
	srv := newTestServer()
	defer srv.Close()
	resp, _ := get(t, srv.URL+"/healthz", "")
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}
