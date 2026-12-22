package server

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"fileline/internal/config"
	"fileline/internal/db"
	"fileline/internal/logger"
	"fileline/internal/translations"
)

const maxPoolBufferSize = 1 << 20 // 1 MiB

var templateBufferPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 16<<10))
	},
}

var gzipWriterPool = sync.Pool{
	New: func() any {
		return gzip.NewWriter(io.Discard)
	},
}

func (s *Server) renderTemplate(w http.ResponseWriter, r *http.Request, name string, data interface{}, statusCode ...int) {
	t, ok := s.tmpls[name]
	if !ok {
		s.internalError(w, r, "Template not found: "+name, nil)
		return
	}
	s.mu.RLock()
	minifyEnabled := s.cfg == nil || s.cfg.MinifyResponses
	gzipEnabled := s.cfg == nil || s.cfg.GzipEnabled
	s.mu.RUnlock()
	useGzip := gzipEnabled && r != nil && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")

	status := http.StatusOK
	if len(statusCode) > 0 && statusCode[0] > 0 {
		status = statusCode[0]
	} else if name == "404.html" {
		status = http.StatusNotFound
	}

	var guestKey guestPageKey
	var isGuestPage bool

	// Inject language into data if it's a map
	if m, ok := data.(map[string]interface{}); ok {
		s.mu.RLock()
		serverCfg := s.cfg
		s.mu.RUnlock()
		switch v := m["Config"].(type) {
		case *config.Config:
			if v != nil {
				m["Config"] = v.SanitizedView()
			} else if serverCfg != nil {
				m["Config"] = serverCfg.SanitizedView()
			} else {
				m["Config"] = config.ConfigView{}
			}
			if user, ok := m["User"].(*db.User); ok && user != nil {
				safeUser := *user
				safeUser.PasswordHash = ""
				safeUser.RecoveryCodeHash = ""
				safeUser.WebAuthnData = ""
				safeUser.SessionVersion = 0
				if user.TOTPSecret != "" {
					safeUser.TOTPSecret = "configured"
				}
				m["User"] = &safeUser
			}
		case config.Config:
			m["Config"] = v.SanitizedView()
		case config.ConfigView:
			// Already sanitized
		case *config.ConfigView:
			if v != nil {
				m["Config"] = *v
			} else {
				m["Config"] = config.ConfigView{}
			}
		default:
			if serverCfg != nil {
				m["Config"] = serverCfg.SanitizedView()
			} else {
				m["Config"] = config.ConfigView{}
			}
		}
		lang := ""
		if serverCfg != nil {
			lang = serverCfg.DefaultLanguage
		}
		if lang == "" {
			lang = "en"
		}
		if r != nil {
			if cookie, err := r.Cookie("lang"); err == nil && cookie.Value != "" {
				lang = cookie.Value
			}
			// If user is logged in, use user's preferred language from cached context user (or map["User"]) without an extra DB query
			var user *db.User
			if u, ok := userFrom(r.Context()); ok {
				user = u
			} else if u, ok := m["User"].(*db.User); ok && u != nil {
				user = u
			}
			uname, _ := usernameFrom(r.Context())
			if user == nil && uname != "" {
				s.mu.RLock()
				database := s.db
				s.mu.RUnlock()
				if database != nil {
					user, _ = db.GetUserByUsername(r.Context(), database, uname)
				}
			}
			if user != nil && user.Language != "" && user.Language != "global" {
				lang = user.Language
			}
			if uname != "" {
				if _, hasUsername := m["Username"]; !hasUsername {
					m["Username"] = uname
				}
				if _, hasUser := m["User"]; !hasUser && user != nil {
					m["User"] = user
				}
				if code, ok := s.recoveryCodeStore.LoadAndDelete(uname); ok {
					m["NewRecoveryCode"] = code
				}
			}
		}
		m["Language"] = lang
		m["Languages"] = translations.AvailableLanguages()
		m["LanguageNames"] = translations.LanguageNames

		if guestKey, isGuestPage = newGuestPageKey(name, m, lang, minifyEnabled, useGzip); isGuestPage {
			if page, ok := s.guestPages.get(guestKey); ok {
				writeHTML(w, status, page.body, useGzip)
				return
			}
		}
	}

	buf := getTemplateBuffer()
	defer putTemplateBuffer(buf)

	if err := t.ExecuteTemplate(buf, name, data); err != nil {
		logger.Error("Error rendering template %s: %v", name, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	body := buf.Bytes()

	if minifyEnabled {
		minified := getTemplateBuffer()
		defer putTemplateBuffer(minified)
		minified.Grow(len(body))
		// append may outgrow the pooled buffer (comments get longer); body then simply owns its memory.
		body = appendHTMLSingleLine(minified.AvailableBuffer(), body)
	}

	if useGzip {
		compressed := getTemplateBuffer()
		defer putTemplateBuffer(compressed)
		gz := gzipWriterPool.Get().(*gzip.Writer)
		gz.Reset(compressed)
		_, _ = gz.Write(body)
		_ = gz.Close()
		gzipWriterPool.Put(gz)
		body = compressed.Bytes()
	}

	if isGuestPage {
		s.guestPages.put(guestKey, body)
	}
	writeHTML(w, status, body, useGzip)
}

func getTemplateBuffer() *bytes.Buffer {
	buf := templateBufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	return buf
}

func putTemplateBuffer(buf *bytes.Buffer) {
	if buf.Cap() <= maxPoolBufferSize {
		templateBufferPool.Put(buf)
	}
}

// writeHTML sends a finished page. Knowing the full body avoids chunked encoding.
func writeHTML(w http.ResponseWriter, status int, body []byte, gzipped bool) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	if gzipped {
		h.Set("Content-Encoding", "gzip")
		h.Set("Vary", "Accept-Encoding")
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *Server) render404(w http.ResponseWriter, req ...*http.Request) {
	var r *http.Request
	if len(req) > 0 {
		r = req[0]
	}
	s.renderTemplate(w, r, "404.html", map[string]interface{}{"Title": "Not Found", "Config": s.cfg}, http.StatusNotFound)
}

func (s *Server) renderSetupError(w http.ResponseWriter, dbConfigured bool, errorMsg string, statusCode ...int) {
	s.mu.RLock()
	var cfgCopy *config.Config
	if s.cfg != nil {
		c := *s.cfg
		cfgCopy = &c
	}
	s.mu.RUnlock()
	s.renderTemplate(w, nil, "setup.html", map[string]interface{}{
		"Title":        "Setup",
		"Config":       cfgCopy,
		"DBConfigured": dbConfigured,
		"RequireToken": s.setupToken != "",
		"Error":        errorMsg,
	}, statusCode...)
}

func (s *Server) dashboardHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		if user, err := s.currentUser(r); err == nil && user != nil {
			r = r.WithContext(withUser(r.Context(), user))
		}
		s.render404(w, r)
		return
	}
	configured, err := s.CheckConfigured(r.Context())
	if err != nil {
		logger.Error("Database error checking configuration state: %v", err)
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	if !configured {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}
	user, err := s.currentUser(r)
	if err != nil || user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	r = r.WithContext(withUser(r.Context(), user))

	s.mu.RLock()
	database := s.db
	sanitizedDrives := s.cfg.SanitizedDrives()
	s.mu.RUnlock()

	username := user.Username
	filterID := user.ID
	if user.Role == "admin" {
		filterID = 0
	}
	files, err := db.GetRecentFiles(r.Context(), database, 10, filterID)
	if err != nil {
		s.internalError(w, r, "Failed to load recent files for dashboard", err)
		return
	}

	totalUsedBytes, _ := db.GetUserTotalStorage(r.Context(), database, user.ID)
	var defaultDriveName string
	var enabledDrives []config.DriveView
	for _, d := range sanitizedDrives {
		if d.IsDefault || (s.cfg != nil && d.ID == s.cfg.DefaultDriveID) {
			defaultDriveName = d.Name
		}
		if d.Enabled && !d.IsDefault && (s.cfg == nil || d.ID != s.cfg.DefaultDriveID) {
			enabledDrives = append(enabledDrives, d)
		}
	}

	s.renderTemplate(w, r, "dashboard.html", map[string]interface{}{
		"Title":            "Dashboard",
		"Username":         username,
		"User":             user,
		"Files":            files,
		"TotalUsedBytes":   totalUsedBytes,
		"EnabledDrives":    enabledDrives,
		"DefaultDriveName": defaultDriveName,
	})
}

func isLogoFileName(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png", ".jpg", ".jpeg", ".svg":
		return filepath.Base(name) == name
	}
	return false
}

func (s *Server) logoHandler(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	customLogo := s.cfg.CustomLogo
	s.mu.RUnlock()
	// Browsers may keep the logo but must revalidate it on every use, so a new logo shows up at once
	// and an unchanged one costs a 304 instead of the whole image.
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'")

	if customLogo != "" && customLogo != "/static/logo.svg" {
		// The directory also holds config.json and the database: only ever serve an image from it.
		cleanLogo := filepath.Base(filepath.Clean(customLogo))
		if isLogoFileName(cleanLogo) {
			logoPath := filepath.Join("data", cleanLogo)
			if fi, err := os.Stat(logoPath); err == nil {
				w.Header().Set("ETag", fmt.Sprintf(`"%x-%x"`, fi.ModTime().UnixNano(), fi.Size()))
				http.ServeFile(w, r, logoPath)
				return
			}
		}
	}
	s.serveStaticAsset(w, r, s.staticCache["logo.svg"])
}
