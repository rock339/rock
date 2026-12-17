package config

import (
	"strings"
	"testing"
	"time"
)

func TestDialModeOnlyDomain(t *testing.T) {
	for _, v := range []string{"ip", "domain+"} {
		_, err := decode(t, "global {\n  dial_mode: "+v+"\n}\nrouting { fallback: direct }\n")
		if err == nil || !strings.Contains(err.Error(), "not supported in v1") {
			t.Fatalf("dial_mode %s error = %v", v, err)
		}
	}
	if _, err := decode(t, "global {\n  dial_mode: domain\n}\nrouting { fallback: direct }\n"); err != nil {
		t.Fatal(err)
	}
}

func TestConnStateSizeBounds(t *testing.T) {
	_, err := decode(t, "global {\n  conn_state_size: 10\n}\nrouting { fallback: direct }\n")
	if err == nil || !strings.Contains(err.Error(), "conn_state_size") {
		t.Fatalf("small conn_state_size error = %v", err)
	}
	_, err = decode(t, "global {\n  conn_state_size: 2000000\n}\nrouting { fallback: direct }\n")
	if err == nil || !strings.Contains(err.Error(), "conn_state_size") {
		t.Fatalf("large conn_state_size error = %v", err)
	}
}

func TestFakeIPBlockRejected(t *testing.T) {
	_, err := decode(t, "dns {\n  fakeip { enable: true }\n}\nrouting { fallback: direct }\n")
	if err == nil || !strings.Contains(err.Error(), "not part of v1") {
		t.Fatalf("fakeip block error = %v", err)
	}
}

func TestSniffingTimeoutParsed(t *testing.T) {
	cfg, err := decode(t, "global {\n  sniffing_timeout: 10ms\n}\nrouting { fallback: direct }\n")
	if err != nil {
		t.Fatalf("sniffing_timeout must stay parseable: %v", err)
	}
	if cfg.Global.SniffingTimeout != 10*time.Millisecond {
		t.Fatalf("sniffing_timeout = %v", cfg.Global.SniffingTimeout)
	}
}

func TestOutboundMarkArgs(t *testing.T) {
	if v, err := (OutboundRef{Name: "p", Args: []Arg{{Key: "mark", Value: "0x10"}}}).Mark(); err != nil || v != 0x10 {
		t.Fatalf("hex mark = %#x, %v", v, err)
	}
	if v, err := (OutboundRef{Name: "p", Args: []Arg{{Key: "mark", Value: "42"}}}).Mark(); err != nil || v != 42 {
		t.Fatalf("decimal mark = %#x, %v", v, err)
	}
	bad := []OutboundRef{
		{Name: "p", Args: []Arg{{Key: "other", Value: "1"}}},
		{Name: "p", Args: []Arg{{Key: "mark", Value: "1"}, {Key: "mark", Value: "2"}}},
		{Name: "p", Args: []Arg{{Key: "mark", Value: "0x1zz"}}},
		{Name: "p", Args: []Arg{{Key: "mark", Value: "0x100000000"}}},
	}
	for _, ref := range bad {
		if _, err := ref.Mark(); err == nil {
			t.Fatalf("expected an error for args %+v", ref.Args)
		}
	}
}
