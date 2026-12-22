package server

import (
	"net/http"

	"fileline/internal/translations"
)

// untranslatedNotices are messages shown after a redirect that have no translation.
var untranslatedNotices = map[string]bool{
	"Cannot delete admin user":               true,
	"Embed text exceeds maximum length":      true,
	"Incorrect current password or 2FA code": true,
	"Invalid accent color":                   true,
	"Invalid embed color":                    true,
	"Invalid global accent color":            true,
	"Invalid global language":                true,
	"Invalid global theme":                   true,
	"Invalid language":                       true,
	"Invalid logo file content":              true,
	"Invalid storage quota":                  true,
	"Invalid theme":                          true,
	"Logo file too large or invalid form":    true,
	"Password is too common":                 true,
	"Password must be at least 8 characters": true,
	"Password must not exceed 72 characters": true,
	"Too many failed 2FA attempts":           true,
	"Username already exists":                true,
	"Username contains invalid characters":   true,
	"Username is required":                   true,
	"Username must be 3-32 characters":       true,
}

// noticeFrom returns the message a redirect passed in the query parameter name. Only texts FileLine
// itself uses are shown: anyone can send a link, and a text like "Your account is locked, call ..." on
// the login page would otherwise look like it came from this server.
func noticeFrom(r *http.Request, name string) string {
	msg := r.URL.Query().Get(name)
	if msg == "" || untranslatedNotices[msg] || translations.Has(msg) {
		return msg
	}
	return ""
}
