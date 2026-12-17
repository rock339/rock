package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/dns"
	"github.com/rockproxy/rock/internal/outbound"
	"github.com/rockproxy/rock/internal/store"
)

const defaultStateDir = "/var/lib/rock"

// openStoreWithFallback opens the account database. When the default system
// path is unusable (unprivileged development runs) it falls back to
// ./rock-state and says so; an explicit --state-dir failure is fatal.
func openStoreWithFallback(dir string) (*store.Store, string, error) {
	st, err := store.Open(filepath.Join(dir, "rock.db"))
	if err == nil {
		return st, dir, nil
	}
	if dir != defaultStateDir {
		return nil, "", err
	}
	alt := "rock-state"
	fmt.Fprintf(os.Stderr, "warning: state dir %s unavailable (%v); using ./%s\n", dir, err, alt)
	st, err = store.Open(filepath.Join(alt, "rock.db"))
	if err != nil {
		return nil, "", err
	}
	return st, alt, nil
}

// applyStoredOverrides layers settings saved through the API over the file.
func applyStoredOverrides(ctx context.Context, st *store.Store, cfg *config.Config) (bool, error) {
	if st == nil {
		return false, nil
	}
	all, err := st.Settings(ctx)
	if err != nil {
		return false, err
	}
	changed := false
	if raw, ok := all["dns.upstreams"]; ok {
		var ups map[string]string
		if err := json.Unmarshal([]byte(raw), &ups); err != nil {
			return false, fmt.Errorf("settings dns.upstreams: %w", err)
		}
		if len(ups) > 0 {
			cfg.DNS.Upstreams = ups
			// Settings replace URLs, not the `via` wiring: keep only the
			// definitions whose upstream still exists.
			for name := range cfg.DNS.UpstreamVia {
				if _, ok := ups[name]; !ok {
					delete(cfg.DNS.UpstreamVia, name)
				}
			}
			changed = true
		}
	}
	if raw, ok := all["outbound.groups"]; ok {
		var groups []struct {
			Name    string   `json:"name"`
			Members []string `json:"members"`
			Policy  string   `json:"policy"`
		}
		if err := json.Unmarshal([]byte(raw), &groups); err != nil {
			return false, fmt.Errorf("settings outbound.groups: %w", err)
		}
		if len(groups) > 0 {
			cfg.Groups = cfg.Groups[:0]
			for _, g := range groups {
				cfg.Groups = append(cfg.Groups, config.Group{Name: g.Name, Members: g.Members, Policy: g.Policy})
			}
			changed = true
		}
	}
	return changed, nil
}

// loadAndCompileWithStore is loadAndCompile plus persisted settings overrides.
func loadAndCompileWithStore(ctx context.Context, st *store.Store, path string) (*config.Config, *compiler.Artifact, error) {
	cfg, _, err := config.Load(path)
	if err != nil {
		return nil, nil, err
	}
	if _, err := applyStoredOverrides(ctx, st, cfg); err != nil {
		return nil, nil, err
	}
	if err := config.ValidateDNS(cfg); err != nil {
		return nil, nil, err
	}
	if err := checkDNSUpstreams(cfg); err != nil {
		return nil, nil, err
	}
	names := map[string]bool{}
	for n := range cfg.DNS.Upstreams {
		names[n] = true
	}
	if _, err := dns.BuildRouting(cfg, names); err != nil {
		return nil, nil, err
	}
	for _, o := range cfg.Outbounds {
		if o.Link == "" {
			continue
		}
		if err := outbound.Validate(o.Link); err != nil {
			return nil, nil, fmt.Errorf("outbound %q: %w", o.Name, err)
		}
	}
	art, err := compiler.Compile(cfg)
	if err != nil {
		return nil, nil, err
	}
	return cfg, art, nil
}

// validateConfigContent validates a candidate config without touching disk.
func validateConfigContent(content string) error {
	f, err := config.Parse("api.conf", []byte(content))
	if err != nil {
		return err
	}
	cfg, err := config.Decode([]*config.File{f})
	if err != nil {
		return err
	}
	if err := config.ValidateDNS(cfg); err != nil {
		return err
	}
	if err := checkDNSUpstreams(cfg); err != nil {
		return err
	}
	names := map[string]bool{}
	for n := range cfg.DNS.Upstreams {
		names[n] = true
	}
	if _, err := dns.BuildRouting(cfg, names); err != nil {
		return err
	}
	for _, o := range cfg.Outbounds {
		if o.Link == "" {
			continue
		}
		if err := outbound.Validate(o.Link); err != nil {
			return fmt.Errorf("outbound %q: %w", o.Name, err)
		}
	}
	_, err = compiler.Compile(cfg)
	return err
}

// replaceConfig writes content atomically and returns the backup path.
func replaceConfig(path, content string) (string, error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".rock-conf-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	backup := path + ".bak"
	if _, err := os.Stat(path); err == nil {
		// Keep a single backup generation.
		_ = os.Remove(backup)
		if err := os.Rename(path, backup); err != nil {
			_ = os.Remove(tmpName)
			return "", err
		}
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return backup, err
	}
	return backup, nil
}

// topologyEqual reports whether reload can keep the existing dialer set.
// Outbound definitions and group membership are baked into proxy.Router, so
// changing them needs a process restart instead of a silent no-op.
func topologyEqual(a, b *config.Config) bool {
	return reflect.DeepEqual(a.Outbounds, b.Outbounds) && reflect.DeepEqual(a.Groups, b.Groups)
}

// checkDNSUpstreams constructs every configured upstream so a bad scheme or
// malformed URL fails at validate time instead of the first query. A `via`
// upstream is built against a stub dialer: nothing is dialed here.
func checkDNSUpstreams(cfg *config.Config) error {
	var boot *dns.Bootstrap
	if cfg.DNS.Bootstrap != "" {
		b, err := dns.NewBootstrap(cfg.DNS.Bootstrap, cfg.Global.SoMark)
		if err != nil {
			return err
		}
		boot = b
	}
	for name, raw := range cfg.DNS.Upstreams {
		opts := []dns.UpstreamOption{dns.WithMark(cfg.Global.SoMark)}
		if boot != nil {
			opts = append(opts, dns.WithBootstrap(boot))
		}
		if via := cfg.DNS.UpstreamVia[name]; via != "" {
			opts = append(opts, dns.WithVia(dns.DialerFunc(func(context.Context, string, string) (net.Conn, error) {
				return nil, fmt.Errorf("dns upstream %q: via %q is not dialed during validation", name, via)
			})))
		}
		up, err := dns.NewUpstream(name, raw, opts...)
		if err != nil {
			return err
		}
		_ = up.Close()
	}
	return nil
}

// configRevision identifies the on-disk config content used by If-Match.
func configRevision(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:16]
}

// sweepSessions purges expired/revoked sessions once an hour.
func sweepSessions(ctx context.Context, st *store.Store) {
	if st == nil {
		return
	}
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_ = st.PurgeExpired(ctx, time.Now().Unix())
		}
	}
}
