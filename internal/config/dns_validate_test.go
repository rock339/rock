package config

import (
	"strings"
	"testing"
)

func TestDNSValid(t *testing.T) {
	cfg, err := decode(t, `
dns {
  upstream {
    alidns: 'udp://223.5.5.5:53'
    googledns: 'tls://dns.google:853'
  }
  routing {
    request {
      qname(geosite:cn) -> alidns
      fallback: googledns
    }
    response {
      upstream(googledns) -> accept
      fallback: accept
    }
  }
}
routing { fallback: direct }
`)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDNS(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestDNSUndefinedUpstream(t *testing.T) {
	cfg, err := decode(t, `
dns {
  upstream { alidns: 'udp://223.5.5.5:53' }
  routing { request { qname(geosite:cn) -> nope
    fallback: alidns } }
}
routing { fallback: direct }
`)
	if err != nil {
		t.Fatal(err)
	}
	err = ValidateDNS(cfg)
	if err == nil || !strings.Contains(err.Error(), "not defined") {
		t.Fatalf("error = %v", err)
	}
}

func TestDNSRulesWithoutUpstream(t *testing.T) {
	cfg, err := decode(t, "dns { routing { request { fallback: asis } } }\nrouting { fallback: direct }\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDNS(cfg); err == nil {
		t.Fatal("expected error")
	}
}
