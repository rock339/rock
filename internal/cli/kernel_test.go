package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestApplyKernelParameters(t *testing.T) {
	root := t.TempDir()
	oldRoot, oldTHP := procSysRoot, thpEnabled
	t.Cleanup(func() { procSysRoot, thpEnabled = oldRoot, oldTHP })
	procSysRoot = root
	for _, s := range kernelSysctls {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, s.name)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := applyKernelParameters(); err != nil {
		t.Fatal(err)
	}
	for _, s := range kernelSysctls {
		got, err := os.ReadFile(filepath.Join(root, s.name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != s.value {
			t.Fatalf("%s = %q, want %q", s.name, got, s.value)
		}
	}
	procSysRoot = filepath.Join(root, "missing")
	if err := applyKernelParameters(); err == nil {
		t.Fatal("expected errors when /proc/sys entries are missing")
	}
}

func TestDisableTHP(t *testing.T) {
	root := t.TempDir()
	oldTHP := thpEnabled
	t.Cleanup(func() { thpEnabled = oldTHP })
	thpEnabled = filepath.Join(root, "enabled")
	if err := disableTHP(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(thpEnabled)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "never\n" {
		t.Fatalf("thp = %q", got)
	}
	thpEnabled = filepath.Join(root, "missing", "enabled")
	if err := disableTHP(); err != nil {
		t.Fatalf("missing THP knob must be a no-op, got %v", err)
	}
}
