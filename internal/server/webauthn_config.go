package server

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"fileline/internal/config"
	"fileline/internal/logger"

	"github.com/go-webauthn/webauthn/webauthn"
)

// publicSchemeAndHost returns the externally visible scheme and host[:port] users type into the browser.
// Behind a reverse proxy the internal listen port is never appended (the proxy terminates on 80/443
// unless the configured domain explicitly contains a port).
func publicSchemeAndHost(cfg *config.Config) (string, string) {
	schema := "http"
	if cfg.SSL || cfg.ReverseProxy {
		schema = "https"
	}
	domain := strings.TrimSpace(cfg.Domain)
	if domain == "" {
		domain = "localhost"
	}
	if !strings.Contains(domain, ":") && !cfg.ReverseProxy && cfg.Port > 0 {
		if (schema == "http" && cfg.Port != 80) || (schema == "https" && cfg.Port != 443) {
			domain = fmt.Sprintf("%s:%d", domain, cfg.Port)
		}
	}
	return schema, domain
}

// publicOrigin returns e.g. "https://files.example.com".
func publicOrigin(cfg *config.Config) string {
	schema, host := publicSchemeAndHost(cfg)
	return schema + "://" + host
}

// rpIDFromDomain strips the port from the configured domain (RP ID must be a bare host).
func rpIDFromDomain(domain string) string {
	rpID := strings.TrimSpace(domain)
	if h, _, err := net.SplitHostPort(rpID); err == nil {
		rpID = h
	}
	rpID = strings.Trim(rpID, "[]")
	if rpID == "" {
		rpID = "localhost"
	}
	return strings.ToLower(rpID)
}

// buildWebAuthnConfig creates the relying-party configuration from the server config.
func buildWebAuthnConfig(cfg *config.Config) *webauthn.Config {
	rpID := rpIDFromDomain(cfg.Domain)
	origins := []string{publicOrigin(cfg)}
	if rpID == "localhost" || rpID == "127.0.0.1" {
		portStr := ""
		if cfg.Port != 80 && cfg.Port != 443 && cfg.Port > 0 {
			portStr = fmt.Sprintf(":%d", cfg.Port)
		}
		for _, sch := range []string{"http", "https"} {
			origins = append(origins,
				fmt.Sprintf("%s://localhost%s", sch, portStr),
				fmt.Sprintf("%s://127.0.0.1%s", sch, portStr),
			)
		}
	}
	return &webauthn.Config{
		RPDisplayName: "FileLine",
		RPID:          rpID,
		RPOrigins:     dedupeStrings(origins),
	}
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := in[:0]
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// reloadWebAuthnLocked (re)initializes the WebAuthn relying party and trusts the public origin for CSRF
// protection. Caller must hold s.mu (write lock) or be in the constructor.
func (s *Server) reloadWebAuthnLocked() {
	wc := buildWebAuthnConfig(s.cfg)
	wa, err := webauthn.New(wc)
	if err != nil {
		logger.Error("Failed to initialize WebAuthn (rpID=%q origins=%v): %v", wc.RPID, wc.RPOrigins, err)
		s.webAuthn = nil
	} else {
		s.webAuthn = wa
		logger.Info("Passkeys (WebAuthn) configured: rpID=%s origins=%s", wc.RPID, strings.Join(wc.RPOrigins, ", "))
	}
	if s.cop != nil {
		_ = s.cop.AddTrustedOrigin(publicOrigin(s.cfg))
	}
}

// getWebAuthn returns the current WebAuthn relying party (may be nil if misconfigured).
func (s *Server) getWebAuthn() *webauthn.WebAuthn {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.webAuthn
}

// webAuthnUnavailable writes a consistent error when passkeys are not configured.
func webAuthnUnavailable(w http.ResponseWriter) {
	http.Error(w, "Passkeys are not configured correctly on this server (check the public domain in Settings)", http.StatusServiceUnavailable)
}

// normalizeDomainInput accepts "files.example.com", "https://files.example.com/", "host:8443"
// and returns the host[:port] form plus the scheme if one was given.
func normalizeDomainInput(raw string) (host string, scheme string, err error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", "", errors.New("domain is required")
	}
	if strings.Contains(v, "://") {
		u, perr := url.Parse(v)
		if perr != nil || u.Host == "" {
			return "", "", errors.New("invalid domain")
		}
		scheme = strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", "", errors.New("invalid domain scheme")
		}
		v = u.Host
	} else if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	v = strings.ToLower(strings.TrimSuffix(v, "."))
	h := v
	if hh, port, serr := net.SplitHostPort(v); serr == nil {
		h = hh
		if port == "" {
			return "", "", errors.New("invalid port")
		}
		for _, c := range port {
			if c < '0' || c > '9' {
				return "", "", errors.New("invalid port")
			}
		}
	}
	h = strings.Trim(h, "[]")
	if h == "" || len(h) > 253 {
		return "", "", errors.New("invalid domain")
	}
	if net.ParseIP(h) == nil {
		for _, label := range strings.Split(h, ".") {
			if label == "" || len(label) > 63 {
				return "", "", errors.New("invalid domain")
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return "", "", errors.New("invalid domain")
				}
			}
		}
	}
	return v, scheme, nil
}

// detectedAccess describes how the current request reached the server; used to pre-fill and
// sanity-check the public domain / reverse proxy settings in the web configurator.
type detectedAccess struct {
	Host          string // host[:port] as seen by the browser (X-Forwarded-Host when proxied)
	Scheme        string // http / https as seen by the browser
	ViaProxy      bool   // request carried reverse proxy headers
	DirectHost    string // Host header received by FileLine itself
	RemoteAddr    string
	ProxyHeaders  []string
	IsIP          bool
	IsLocalhost   bool
	SecureContext bool
}

func detectAccess(r *http.Request) detectedAccess {
	d := detectedAccess{DirectHost: r.Host, Host: r.Host, Scheme: "http", RemoteAddr: r.RemoteAddr}
	if r.TLS != nil {
		d.Scheme = "https"
	}
	for _, hname := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "Forwarded", "Cf-Connecting-Ip", "Cf-Visitor"} {
		if r.Header.Get(hname) != "" {
			d.ProxyHeaders = append(d.ProxyHeaders, hname)
		}
	}
	d.ViaProxy = len(d.ProxyHeaders) > 0
	if xfh := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); xfh != "" {
		d.Host = xfh
	}
	if xfp := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])); xfp == "https" || xfp == "http" {
		d.Scheme = xfp
	}
	if fwd := r.Header.Get("Forwarded"); fwd != "" {
		for _, part := range strings.Split(strings.Split(fwd, ",")[0], ";") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) != 2 {
				continue
			}
			val := strings.Trim(kv[1], "\"")
			switch strings.ToLower(kv[0]) {
			case "host":
				d.Host = val
			case "proto":
				if val == "https" || val == "http" {
					d.Scheme = val
				}
			}
		}
	}
	host := rpIDFromDomain(d.Host)
	d.IsIP = net.ParseIP(host) != nil
	d.IsLocalhost = host == "localhost" || host == "127.0.0.1" || host == "::1"
	d.SecureContext = d.Scheme == "https" || d.IsLocalhost
	return d
}

// passkeyStatus summarizes whether passkeys can work for the current request with the current config.
type passkeyStatus struct {
	RPID           string
	Origin         string
	Detected       detectedAccess
	DomainMismatch bool
	SchemeMismatch bool
	IPDomain       bool
	DefaultDomain  bool
	InsecureOrigin bool
	OK             bool
}

func (s *Server) passkeyStatusFor(r *http.Request) passkeyStatus {
	s.mu.RLock()
	cfg := *s.cfg
	enabled := s.webAuthn != nil
	s.mu.RUnlock()
	st := passkeyStatus{
		RPID:     rpIDFromDomain(cfg.Domain),
		Origin:   publicOrigin(&cfg),
		Detected: detectAccess(r),
	}
	_, pubHost := publicSchemeAndHost(&cfg)
	pubScheme, _ := publicSchemeAndHost(&cfg)
	st.DomainMismatch = !strings.EqualFold(pubHost, st.Detected.Host) && !strings.EqualFold(rpIDFromDomain(st.Detected.Host), st.RPID)
	st.SchemeMismatch = !st.DomainMismatch && pubScheme != st.Detected.Scheme
	st.IPDomain = net.ParseIP(st.RPID) != nil && st.RPID != "127.0.0.1"
	st.DefaultDomain = st.RPID == "localhost" && !st.Detected.IsLocalhost
	st.InsecureOrigin = pubScheme != "https" && st.RPID != "localhost" && st.RPID != "127.0.0.1"
	st.OK = enabled && !st.DomainMismatch && !st.SchemeMismatch && !st.IPDomain && !st.DefaultDomain && !st.InsecureOrigin
	return st
}
