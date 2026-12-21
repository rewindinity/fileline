package server

import (
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"fileline/internal/db"
	"fileline/internal/logger"
)

// networkEnvLocked reports which network settings are forced by environment variables
// (changes made in the UI would be overridden on the next restart).
func networkEnvLocked() map[string]bool {
	locked := map[string]bool{}
	for key, env := range map[string]string{"Domain": "FL_DOMAIN", "ReverseProxy": "FL_REVERSE_PROXY", "TrustedProxies": "FL_TRUSTED_PROXIES"} {
		if _, ok := os.LookupEnv(env); ok {
			locked[key] = true
		}
	}
	return locked
}

// parseTrustedProxiesInput parses a comma/whitespace separated list of IPs or CIDRs.
func parseTrustedProxiesInput(raw string) ([]string, bool) {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if _, err := netip.ParsePrefix(f); err == nil {
			out = append(out, f)
			continue
		}
		if _, err := netip.ParseAddr(f); err == nil {
			out = append(out, f)
			continue
		}
		return nil, false
	}
	return out, true
}

// applyNetworkForm validates domain / reverse proxy / trusted proxies form values and applies them to
// s.cfg (caller must hold s.mu write lock). Returns a user-facing error message or "".
func (s *Server) applyNetworkFormLocked(r *http.Request) string {
	if _, present := r.Form["domain"]; !present {
		// Older clients / scripted setup without network fields: keep the current values.
		return ""
	}
	host, scheme, err := normalizeDomainInput(r.FormValue("domain"))
	if err != nil {
		return "Invalid public domain"
	}
	reverseProxy := r.FormValue("reverse_proxy") == "on"
	proxies, ok := parseTrustedProxiesInput(r.FormValue("trusted_proxies"))
	if !ok {
		return "Invalid trusted proxy list (use IP addresses or CIDR ranges)"
	}
	if scheme == "https" && !reverseProxy && !s.cfg.SSL {
		return "HTTPS domain requires built-in SSL or a reverse proxy"
	}
	s.cfg.Domain = host
	s.cfg.ReverseProxy = reverseProxy
	s.cfg.TrustedProxies = proxies
	s.reloadWebAuthnLocked()
	return ""
}

func (s *Server) settingsActionNetwork(w http.ResponseWriter, r *http.Request, user *db.User) {
	if user.Role != "admin" {
		s.renderTemplate(w, r, "404.html", map[string]interface{}{"Title": "Not Found"})
		return
	}
	s.mu.Lock()
	if msg := s.applyNetworkFormLocked(r); msg != "" {
		s.mu.Unlock()
		http.Redirect(w, r, "/settings/account?error="+url.QueryEscape(msg)+"#network", http.StatusFound)
		return
	}
	saveErr := s.saveConfigLocked()
	domain, rp := s.cfg.Domain, s.cfg.ReverseProxy
	s.mu.Unlock()
	if saveErr != nil {
		logger.Error("Failed to save network settings: %v", saveErr)
	}
	logger.Action("User '%s' updated network settings (domain=%s, reverse_proxy=%t)", user.Username, domain, rp)
	http.Redirect(w, r, "/settings/account?success=Network+settings+saved#network", http.StatusFound)
}
