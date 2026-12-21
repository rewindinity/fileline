package server

import (
	"net/http/httptest"
	"testing"

	"fileline/internal/config"
)

func TestNormalizeDomainInput(t *testing.T) {
	cases := map[string]string{
		"files.some.pl":              "files.some.pl",
		"https://Files.Some.pl/":     "files.some.pl",
		"files.some.pl:8443":         "files.some.pl:8443",
		"http://localhost:8080/path": "localhost:8080",
	}
	for in, want := range cases {
		got, _, err := normalizeDomainInput(in)
		if err != nil || got != want {
			t.Errorf("normalizeDomainInput(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "ftp://x.pl", "bad host.pl", "x.pl:abc"} {
		if _, _, err := normalizeDomainInput(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestBuildWebAuthnConfigReverseProxy(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Domain = "files.some.pl"
	cfg.ReverseProxy = true
	cfg.Port = 8080
	wc := buildWebAuthnConfig(&cfg)
	if wc.RPID != "files.some.pl" || len(wc.RPOrigins) != 1 || wc.RPOrigins[0] != "https://files.some.pl" {
		t.Fatalf("unexpected config: %+v", wc)
	}
}

func TestDetectAccessProxyHeaders(t *testing.T) {
	r := httptest.NewRequest("GET", "http://127.0.0.1:8080/setup", nil)
	r.Header.Set("X-Forwarded-Host", "files.some.pl")
	r.Header.Set("X-Forwarded-Proto", "https")
	d := detectAccess(r)
	if !d.ViaProxy || d.Host != "files.some.pl" || d.Scheme != "https" {
		t.Fatalf("unexpected detection: %+v", d)
	}
}
