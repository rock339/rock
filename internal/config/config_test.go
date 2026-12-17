package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func decode(t *testing.T, src string) (*Config, error) {
	t.Helper()
	f, err := Parse("test.conf", []byte(src))
	if err != nil {
		return nil, err
	}
	return Decode([]*File{f})
}

func TestDecodeMinimal(t *testing.T) {
	cfg, err := decode(t, `
version: 1
global {
  tproxy_port: 12345
  lan_interface: br-lan, eth1
  wan_interface: eth0
  sniffing_timeout: 50ms
}
outbound {
  direct {}
  block {}
  hk: 'socks5://127.0.0.1:1080'
}
group {
  proxy {
    members: [hk, direct]
    policy: min_moving_avg
  }
}
routing {
  dip(geoip:private) -> direct
  dport(80, 443) -> proxy
  fallback: direct
}
api {
  listen: 127.0.0.1:19527
  secret: 'token'
}
`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Global.TPROXYPort != 12345 {
		t.Errorf("tproxy_port = %d", cfg.Global.TPROXYPort)
	}
	if len(cfg.Global.LANInterfaces) != 2 || cfg.Global.LANInterfaces[0] != "br-lan" {
		t.Errorf("lan interfaces = %v", cfg.Global.LANInterfaces)
	}
	if cfg.Global.SniffingTimeout.Milliseconds() != 50 {
		t.Errorf("sniffing_timeout = %v", cfg.Global.SniffingTimeout)
	}
	if len(cfg.Outbounds) != 3 {
		t.Errorf("outbounds = %d", len(cfg.Outbounds))
	}
	if len(cfg.Groups) != 1 || cfg.Groups[0].Policy != "min_moving_avg" {
		t.Errorf("groups = %+v", cfg.Groups)
	}
	if len(cfg.Routing.Rules) != 2 || cfg.Routing.Fallback != "direct" {
		t.Errorf("routing = %+v", cfg.Routing)
	}
	if got := cfg.Routing.Rules[1].Conditions[0].Args[0].Value; got != "80" {
		t.Errorf("first dport arg = %q", got)
	}
}

func TestGroupPolicyMinAvg10IsAccepted(t *testing.T) {
	cfg, err := decode(t, `
group { proxy { members: [direct]
  policy: min_avg10 } }
routing { fallback: direct }
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Groups) != 1 || cfg.Groups[0].Policy != "min_avg10" {
		t.Fatalf("groups = %+v", cfg.Groups)
	}
}

func TestGroupPolicyRejectsUnknownValue(t *testing.T) {
	_, err := decode(t, `
group { proxy { members: [direct]
  policy: nope } }
routing { fallback: direct }
`)
	if err == nil {
		t.Fatal("expected an unsupported policy error")
	}
	if !strings.Contains(err.Error(), "min_avg10") {
		t.Fatalf("error should list accepted policies: %v", err)
	}
}

func TestUnknownKeyHasPosition(t *testing.T) {
	_, err := decode(t, "global {\n  bogus_key: 1\n}\nrouting { fallback: direct }\n")
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "2:3") || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("error = %v", err)
	}
}

func TestSyntaxErrorPosition(t *testing.T) {
	_, err := decode(t, "global {\n  lan_interface br-lan\n}\n")
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "2:") {
		t.Fatalf("error = %v", err)
	}
}

func TestDuplicateSection(t *testing.T) {
	_, err := decode(t, "global {}\nglobal {}\nrouting { fallback: direct }\n")
	if err == nil || !strings.Contains(err.Error(), "duplicate section") {
		t.Fatalf("error = %v", err)
	}
}

func TestAPIRequiresSecretOffLoopback(t *testing.T) {
	_, err := decode(t, "api {\n  listen: 0.0.0.0:9527\n}\nrouting { fallback: direct }\n")
	if err == nil || !strings.Contains(err.Error(), "api.secret is required") {
		t.Fatalf("error = %v", err)
	}
}

func TestFakeIPRejectedInV1(t *testing.T) {
	_, err := decode(t, "dns {\n  mode: fakeip\n}\nrouting { fallback: direct }\n")
	if err == nil || !strings.Contains(err.Error(), "not part of v1") {
		t.Fatalf("error = %v", err)
	}
}

func TestIncludeCycle(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.conf")
	b := filepath.Join(dir, "b.conf")
	if err := os.WriteFile(a, []byte("include { 'b.conf' }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("include { 'a.conf' }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Load(a)
	if err == nil || !strings.Contains(err.Error(), "circular include") {
		t.Fatalf("error = %v", err)
	}
}

func TestIncludeEscapeRejected(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "escape.conf")
	if err := os.WriteFile(outside, []byte("global {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(sub, "entry.conf")
	if err := os.WriteFile(entry, []byte("include { '../escape.conf' }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Load(entry)
	if err == nil || !strings.Contains(err.Error(), "escapes the entry directory") {
		t.Fatalf("error = %v", err)
	}
}

func TestIncludeMerges(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "routing.conf"), []byte("routing {\n  dport(22) -> block\n  fallback: direct\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "entry.conf")
	if err := os.WriteFile(entry, []byte("include { 'routing.conf' }\nglobal { lan_interface: br-lan }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, files, err := Load(entry)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Errorf("files = %d, want 2", len(files))
	}
	if len(cfg.Routing.Rules) != 1 {
		t.Errorf("rules = %d", len(cfg.Routing.Rules))
	}
	if len(cfg.Global.LANInterfaces) != 1 {
		t.Errorf("lan = %v", cfg.Global.LANInterfaces)
	}
}

func TestDefaults(t *testing.T) {
	cfg, err := decode(t, "routing { fallback: direct }\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Global.TPROXYPort != 12345 || cfg.DNS.Mode != "realip" || cfg.API.Listen != "127.0.0.1:9527" {
		t.Fatalf("defaults = %+v", cfg)
	}
	if cfg.Global.SoMark != DefaultSoMark || cfg.Global.SoMark == 0 {
		t.Fatalf("default so_mark = %#x, want %#x", cfg.Global.SoMark, DefaultSoMark)
	}
}

func TestSoMarkMustBeNonZero(t *testing.T) {
	if _, err := decode(t, "global { so_mark: 0 }\nrouting { fallback: direct }\n"); err == nil || !strings.Contains(err.Error(), "so_mark") {
		t.Fatalf("so_mark=0 error = %v, want rejection", err)
	}
	cfg, err := decode(t, "global { so_mark: 0x1234 }\nrouting { fallback: direct }\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Global.SoMark != 0x1234 {
		t.Fatalf("so_mark = %#x", cfg.Global.SoMark)
	}
}
