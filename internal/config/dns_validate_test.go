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

func TestDNSUpstreamViaParsed(t *testing.T) {
	cfg, err := decode(t, `
outbound {
  socks: 'socks5://127.0.0.1:1080'
}
group {
  proxy { members: [socks] }
}
dns {
  bootstrap: 'udp://223.5.5.5'
  upstream {
    plain: 'udp://1.1.1.1:53'
    secure {
      url: 'tls://dns.google:853'
      via: proxy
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
	if got := cfg.DNS.Upstreams["secure"]; got != "tls://dns.google:853" {
		t.Fatalf("secure url = %q", got)
	}
	if got := cfg.DNS.UpstreamVia["secure"]; got != "proxy" {
		t.Fatalf("secure via = %q", got)
	}
	if _, ok := cfg.DNS.UpstreamVia["plain"]; ok {
		t.Fatal("plain upstream must not have a via")
	}
	if cfg.DNS.Bootstrap != "udp://223.5.5.5" {
		t.Fatalf("bootstrap = %q", cfg.DNS.Bootstrap)
	}
	if s := DNSSummary(cfg); !strings.Contains(s, "secure(tls via proxy)") {
		t.Fatalf("summary = %q", s)
	}
}

func TestDNSUpstreamViaRejections(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "unknown outbound",
			src: `
outbound { socks: 'socks5://127.0.0.1:1080' }
dns { bootstrap: 'udp://223.5.5.5'
  upstream { secure { url: 'tls://1.1.1.1:853'
    via: nope } } }
routing { fallback: direct }
`,
			want: "not a defined outbound",
		},
		{
			name: "direct is not a proxy",
			src: `
dns { bootstrap: 'udp://223.5.5.5'
  upstream { secure { url: 'tls://1.1.1.1:853'
    via: direct } } }
routing { fallback: direct }
`,
			want: "is not an outbound",
		},
		{
			name: "udp cannot be proxied",
			src: `
outbound { socks: 'socks5://127.0.0.1:1080' }
dns { bootstrap: 'udp://223.5.5.5'
  upstream { plain { url: 'udp://1.1.1.1:53'
    via: socks } } }
routing { fallback: direct }
`,
			want: "not supported for udp",
		},
		{
			name: "named upstream needs bootstrap",
			src: `
outbound { socks: 'socks5://127.0.0.1:1080' }
dns { upstream { secure { url: 'tls://dns.google:853'
    via: socks } } }
routing { fallback: direct }
`,
			want: "needs dns.bootstrap",
		},
		{
			name: "bootstrap must be an ip literal",
			src: `
outbound { socks: 'socks5://127.0.0.1:1080' }
dns { bootstrap: 'udp://bootstrap.example'
  upstream { secure { url: 'tls://dns.google:853'
    via: socks } } }
routing { fallback: direct }
`,
			want: "not an IP literal",
		},
		{
			name: "bootstrap cannot use tls",
			src: `
outbound { socks: 'socks5://127.0.0.1:1080' }
dns { bootstrap: 'tls://223.5.5.5'
  upstream { secure { url: 'tls://dns.google:853'
    via: socks } } }
routing { fallback: direct }
`,
			want: "bootstrap must stay direct",
		},
		{
			name: "upstream points at dns.listen",
			src: `
dns { listen: '127.0.0.1:5353'
  upstream { self: 'udp://127.0.0.1:5353' } }
routing { fallback: direct }
`,
			want: "rock would query itself",
		},
		{
			name: "wildcard listen catches loopback upstream",
			src: `
dns { listen: '0.0.0.0:53'
  upstream { self: 'udp://127.0.0.1:53' } }
routing { fallback: direct }
`,
			want: "rock would query itself",
		},
		{
			name: "bootstrap points at dns.listen",
			src: `
outbound { socks: 'socks5://127.0.0.1:1080' }
dns { listen: '127.0.0.1:5353'
  bootstrap: 'udp://127.0.0.1:5353'
  upstream { plain: 'udp://1.1.1.1:53' } }
routing { fallback: direct }
`,
			want: "rock would query itself",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := decode(t, tc.src)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			err = ValidateDNS(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestDNSListenDifferentPortIsNotALoop(t *testing.T) {
	cfg, err := decode(t, `
dns { listen: '127.0.0.1:5353'
  upstream { local: 'udp://127.0.0.1:53' } }
routing { fallback: direct }
`)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDNS(cfg); err != nil {
		t.Fatalf("loopback upstream on another port must be allowed: %v", err)
	}
}
