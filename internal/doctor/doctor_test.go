package doctor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeProbe struct {
	rel   string
	btf   bool
	caps  map[string]bool
	obj   bool
	mem   uint64
	paths map[string]bool
}

func (f fakeProbe) KernelRelease() (string, error) {
	if f.rel == "" {
		return "", errors.New("boom")
	}
	return f.rel, nil
}
func (f fakeProbe) HasBTF() (bool, string) {
	if f.btf {
		return true, "present"
	}
	return false, "missing"
}
func (f fakeProbe) Capabilities() (map[string]bool, string) {
	return f.caps, "fake"
}
func (f fakeProbe) Object() (bool, string) {
	if f.obj {
		return true, "present"
	}
	return false, "missing"
}
func (f fakeProbe) MemAvailable() (uint64, error) { return f.mem, nil }
func (f fakeProbe) LookPath(name string) (string, bool) {
	if f.paths != nil && f.paths[name] {
		return "/usr/bin/" + name, true
	}
	return "", false
}

func goodProbe() fakeProbe {
	return fakeProbe{
		rel:   "6.12.0-rock",
		btf:   true,
		caps:  map[string]bool{"cap_bpf": true, "cap_net_admin": true, "cap_sys_admin": true},
		obj:   true,
		mem:   1 << 30,
		paths: map[string]bool{"tc": true},
	}
}

func status(rep Report, name string) Status {
	for _, c := range rep.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return ""
}

func TestAllGood(t *testing.T) {
	rep := RunWith(goodProbe(), Options{})
	if !rep.OK() {
		t.Fatalf("expected OK, got %+v", rep.Checks)
	}
}

func TestOldKernelFails(t *testing.T) {
	p := goodProbe()
	p.rel = "5.15.150"
	rep := RunWith(p, Options{})
	if rep.OK() || status(rep, "kernel") != Fail {
		t.Fatalf("kernel check = %+v", rep.Checks)
	}
}

func TestMissingBTFFails(t *testing.T) {
	p := goodProbe()
	p.btf = false
	rep := RunWith(p, Options{})
	if rep.OK() || status(rep, "btf") != Fail {
		t.Fatalf("btf check = %+v", rep.Checks)
	}
}

func TestMissingCapBPFFails(t *testing.T) {
	p := goodProbe()
	p.caps["cap_bpf"] = false
	rep := RunWith(p, Options{})
	if rep.OK() || status(rep, "cap_bpf") != Fail {
		t.Fatalf("cap check = %+v", rep.Checks)
	}
}

func TestMissingObjectFails(t *testing.T) {
	p := goodProbe()
	p.obj = false
	rep := RunWith(p, Options{})
	if rep.OK() || status(rep, "ebpf_object") != Fail {
		t.Fatalf("object check = %+v", rep.Checks)
	}
}

func TestConfigCheck(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.conf")
	if err := os.WriteFile(good, []byte("routing { dport(80) -> block\n fallback: direct }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := RunWith(goodProbe(), Options{ConfigPath: good})
	if status(rep, "config") != Pass {
		t.Fatalf("config check = %+v", rep.Checks)
	}
	bad := filepath.Join(dir, "bad.conf")
	if err := os.WriteFile(bad, []byte("routing { domain(suffix: x.com) -> direct\n fallback: direct }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep = RunWith(goodProbe(), Options{ConfigPath: bad})
	if status(rep, "config") != Fail {
		t.Fatalf("bad config check = %+v", rep.Checks)
	}
	if !strings.Contains(strings.Join(checksText(rep), "\n"), "not part of P1") {
		t.Fatalf("detail missing: %+v", rep.Checks)
	}
}

func checksText(rep Report) []string {
	var out []string
	for _, c := range rep.Checks {
		out = append(out, c.Name+" "+c.Detail)
	}
	return out
}
