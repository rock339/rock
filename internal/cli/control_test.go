package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/store"
)

func TestValidateConfigContent(t *testing.T) {
	valid := "version: 1\nrouting { fallback: direct }\n"
	if err := validateConfigContent(valid); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for _, bad := range []string{
		"routing { fallback: nowhere }\n",
		"dns { upstream { up: 'gopher://x' } }\nrouting { fallback: direct }\n",
		"routing { dip(not-an-ip) -> direct }\n",
	} {
		if err := validateConfigContent(bad); err == nil {
			t.Errorf("accepted invalid config: %q", bad)
		}
	}
}

func TestReplaceConfigKeepsBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rock.conf")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	backup, err := replaceConfig(path, "new\n")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != "new\n" {
		t.Fatalf("config = %q", got)
	}
	old, err := os.ReadFile(backup)
	if err != nil || string(old) != "old\n" {
		t.Fatalf("backup = %q, %v", old, err)
	}
}

func TestConfigRevisionTracksContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rock.conf")
	if err := os.WriteFile(path, []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	first := configRevision(path)
	if err := os.WriteFile(path, []byte("a\n# edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if second := configRevision(path); second == first || len(second) != 16 {
		t.Fatalf("revision did not change: %q -> %q", first, second)
	}
	if configRevision(filepath.Join(t.TempDir(), "missing")) != "unknown" {
		t.Fatal("missing file should return unknown")
	}
}

func TestApplyStoredOverrides(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "rock.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	if err := st.SetSetting(ctx, "dns.upstreams", `{"stored":"tls://1.1.1.1:853"}`); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, "outbound.groups", `[{"name":"stored","members":["n1"],"policy":"fixed"}]`); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		DNS:    config.DNS{Upstreams: map[string]string{"file": "udp://8.8.8.8:53"}},
		Groups: []config.Group{{Name: "file", Members: []string{"n1"}, Policy: "select"}},
	}
	changed, err := applyStoredOverrides(ctx, st, cfg)
	if err != nil || !changed {
		t.Fatalf("changed = %v, %v", changed, err)
	}
	if _, ok := cfg.DNS.Upstreams["file"]; ok || cfg.DNS.Upstreams["stored"] == "" {
		t.Fatalf("dns upstreams = %v", cfg.DNS.Upstreams)
	}
	if len(cfg.Groups) != 1 || cfg.Groups[0].Name != "stored" || cfg.Groups[0].Policy != "fixed" {
		t.Fatalf("groups = %+v", cfg.Groups)
	}
}

func TestTopologyEqual(t *testing.T) {
	a := &config.Config{
		Outbounds: []config.Outbound{{Name: "n1", Link: "socks5://127.0.0.1:1080"}},
		Groups:    []config.Group{{Name: "g", Members: []string{"n1"}, Policy: "select"}},
	}
	b := &config.Config{
		Outbounds: []config.Outbound{{Name: "n1", Link: "socks5://127.0.0.1:1080"}},
		Groups:    []config.Group{{Name: "g", Members: []string{"n1"}, Policy: "select"}},
	}
	if !topologyEqual(a, b) {
		t.Fatal("identical topology reported different")
	}
	b.Groups[0].Policy = "min"
	if topologyEqual(a, b) {
		t.Fatal("group change not detected")
	}
	b.Groups[0].Policy = "select"
	b.Outbounds[0].Link = "socks5://127.0.0.1:1081"
	if topologyEqual(a, b) {
		t.Fatal("outbound change not detected")
	}
}

func TestLoadAndCompileWithStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rock.conf")
	src := `version: 1
outbound { n1: 'socks5://127.0.0.1:1080' }
group { proxy { members: [n1] policy: select } }
routing { dip(1.2.3.0/24) -> proxy
  fallback: direct
}
`
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	st, _ := store.Open(filepath.Join(dir, "rock.db"))
	defer func() { _ = st.Close() }()
	if _, _, err := loadAndCompileWithStore(context.Background(), st, path); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if err := st.SetSetting(context.Background(), "outbound.groups",
		`[{"name":"proxy","members":["n1"],"policy":"fixed"}]`); err != nil {
		t.Fatal(err)
	}
	cfg, art, err := loadAndCompileWithStore(context.Background(), st, path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Groups[0].Policy != "fixed" {
		t.Fatalf("policy = %q", cfg.Groups[0].Policy)
	}
	if art.RuleCount() != 2 {
		t.Fatalf("rules = %d", art.RuleCount())
	}
}

func TestStartDNSListenerDisabled(t *testing.T) {
	srv, err := startDNSListener(context.Background(), nil, "", nil)
	if err != nil || srv != nil {
		t.Fatalf("srv = %v, err = %v", srv, err)
	}
}
