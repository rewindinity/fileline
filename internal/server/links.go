package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"fileline/internal/db"
	"fileline/internal/logger"

	"golang.org/x/crypto/bcrypt"
)

// Files can have a password, a download limit and an expiry date. Visitors of a file with a password or
// a limit get a small page first ("gate"). Its form checks the password, uses up one download and sets
// a signed cookie; the content is only delivered with that cookie. A download is therefore counted once
// per visitor and never by link previews or scanners, however many range requests a player sends.

const (
	accessCookieName = "fl_access"
	// accessTTL is how long a visitor can use a file after passing the gate: long enough to watch a film
	// or resume a download. Files deleted for reaching their limit are kept for as long.
	accessTTL = 6 * time.Hour

	minExpirySeconds  = 60
	maxExpirySeconds  = 10 * 365 * 24 * 60 * 60
	maxDownloadsLimit = 1_000_000

	linkMaxAttempts        = 10
	linkMaxAttemptsPerFile = 100

	expiredFilesBatch = 100
)

// linkOptionsInput holds the link settings of an upload or edit. Fields that were not sent are nil and
// keep their value.
type linkOptionsInput struct {
	ExpiresIn      *int64 `json:"expires_in"` // seconds from now, 0 for never
	MaxDownloads   *int   `json:"max_downloads"`
	LinkPassword   string `json:"link_password"`
	DeleteOnExpiry *bool  `json:"delete_on_expiry"`
	RandomURL      *bool  `json:"random_url"`
}

var (
	errInvalidExpiry       = errors.New("Invalid expiry time")
	errInvalidMaxDownloads = errors.New("Invalid download limit")
)

func linkOptionsFromForm(r *http.Request) (linkOptionsInput, error) {
	in := linkOptionsInput{LinkPassword: r.FormValue("link_password")}
	if v := strings.TrimSpace(r.FormValue("expires_in")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return in, errInvalidExpiry
		}
		in.ExpiresIn = &n
	}
	if v := strings.TrimSpace(r.FormValue("max_downloads")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return in, errInvalidMaxDownloads
		}
		in.MaxDownloads = &n
	}
	// Browsers do not send unchecked boxes; the marker tells them from clients without the option.
	if v := r.FormValue("delete_on_expiry"); v != "" || r.FormValue("link_options_present") == "1" {
		on := v == "on"
		in.DeleteOnExpiry = &on
	}
	if v := r.FormValue("random_url"); v != "" {
		on := v == "on"
		in.RandomURL = &on
	}
	return in, nil
}

// apply validates the settings and stores them in f.
func (in linkOptionsInput) apply(ctx context.Context, f *db.File, now time.Time) error {
	if in.ExpiresIn != nil {
		switch n := *in.ExpiresIn; {
		case n == 0:
			f.ExpiresAt = 0
		case n < minExpirySeconds || n > maxExpirySeconds:
			return errInvalidExpiry
		default:
			f.ExpiresAt = now.Unix() + n
		}
	}
	if in.MaxDownloads != nil {
		if *in.MaxDownloads < 0 || *in.MaxDownloads > maxDownloadsLimit {
			return errInvalidMaxDownloads
		}
		f.MaxDownloads = *in.MaxDownloads
	}
	if in.DeleteOnExpiry != nil {
		f.DeleteOnExpiry = *in.DeleteOnExpiry
	}
	if in.LinkPassword != "" {
		if err := validatePassword(in.LinkPassword); err != nil {
			return err
		}
		hash, err := hashPassword(ctx, in.LinkPassword)
		if err != nil {
			return err
		}
		f.LinkPasswordHash = hash
	}
	return nil
}

func hashPassword(ctx context.Context, password string) (string, error) {
	select {
	case bcryptSlots <- struct{}{}:
		defer func() { <-bcryptSlots }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(hash), err
}

// defaultURLPath makes the link of a file whose owner did not choose one: from its name, or random when
// asked for or configured (random_links).
func (s *Server) defaultURLPath(name string, random *bool) string {
	s.mu.RLock()
	useRandom := s.cfg != nil && s.cfg.RandomLinks
	s.mu.RUnlock()
	if random != nil {
		useRandom = *random
	}
	if useRandom {
		return newRandomURLPath()
	}
	return slugifyURLPath(name)
}

// newRandomURLPath returns a link that cannot be guessed (100 bits).
func newRandomURLPath() string {
	return strings.ToLower(rand.Text()[:20])
}

func canManageFile(user *db.User, f *db.File) bool {
	return user != nil && (user.ID == f.UserID || user.Role == "admin")
}

// accessMAC depends on the password hash, so changing the password ends access given before.
func (s *Server) accessMAC(f *db.File, expires string) string {
	s.mu.RLock()
	key := s.cfg.JWTKey
	s.mu.RUnlock()
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte("fileline-access-v1|" + strconv.Itoa(f.ID) + "|" + expires + "|" + f.LinkPasswordHash))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) hasAccess(r *http.Request, f *db.File, now time.Time) bool {
	for _, c := range r.CookiesNamed(accessCookieName) {
		expires, mac, ok := strings.Cut(c.Value, ".")
		if !ok || !hmac.Equal([]byte(mac), []byte(s.accessMAC(f, expires))) {
			continue
		}
		if t, err := strconv.ParseInt(expires, 10, 64); err == nil && now.Unix() < t {
			return true
		}
	}
	return false
}

func (s *Server) grantAccess(w http.ResponseWriter, f *db.File, now time.Time) {
	expires := strconv.FormatInt(now.Add(accessTTL).Unix(), 10)
	http.SetCookie(w, &http.Cookie{
		Name:     accessCookieName,
		Value:    expires + "." + s.accessMAC(f, expires),
		Path:     "/f/" + url.PathEscape(f.URLPath),
		HttpOnly: true,
		Secure:   s.secureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(accessTTL.Seconds()),
	})
}

// gateTarget is the address of the file with the query parameters it knows.
func gateTarget(r *http.Request, f *db.File) string {
	q := url.Values{}
	for _, name := range []string{"raw", "download"} {
		if r.URL.Query().Get(name) == "1" {
			q.Set(name, "1")
		}
	}
	target := "/f/" + url.PathEscape(f.URLPath)
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	return target
}

func (s *Server) renderGate(w http.ResponseWriter, r *http.Request, f *db.File, errMsg string, status int) {
	data := map[string]interface{}{
		"Title":         "Protected File",
		"Config":        s.cfg,
		"Action":        gateTarget(r, f),
		"NeedsPassword": f.HasLinkPassword(),
		"Limited":       f.MaxDownloads > 0,
		"Error":         errMsg,
	}
	if !f.HasLinkPassword() { // otherwise even the name stays secret
		data["FileName"] = f.DisplayName()
		data["FileSize"] = f.Size
	}
	s.renderTemplate(w, r, "gate.html", data, status)
}

// passGate decides whether a visitor who does not manage f may get its content. If not, it has written
// the response.
func (s *Server) passGate(w http.ResponseWriter, r *http.Request, f *db.File, notFound func()) bool {
	now := time.Now()
	if f.LinkExpired(now) {
		notFound()
		return false
	}
	if !f.Gated() {
		return true
	}
	if s.hasAccess(r, f, now) {
		if r.Method == http.MethodPost {
			http.Redirect(w, r, gateTarget(r, f), http.StatusSeeOther)
			return false
		}
		return true
	}
	if f.DownloadsExhausted() {
		notFound()
		return false
	}
	if r.Method != http.MethodPost {
		s.renderGate(w, r, f, "", http.StatusUnauthorized)
		return false
	}

	if f.HasLinkPassword() && !s.checkLinkPassword(w, r, f, now) {
		return false
	}
	if f.MaxDownloads > 0 {
		s.mu.RLock()
		database := s.db
		s.mu.RUnlock()
		ok, err := db.UseDownload(r.Context(), database, f.ID, now)
		if err != nil {
			s.internalError(w, r, "Failed to count a download", err)
			return false
		}
		if !ok { // somebody else took the last one
			notFound()
			return false
		}
	}
	s.grantAccess(w, f, now)
	http.Redirect(w, r, gateTarget(r, f), http.StatusSeeOther)
	return false
}

func (s *Server) checkLinkPassword(w http.ResponseWriter, r *http.Request, f *db.File, now time.Time) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form submission", http.StatusBadRequest)
		return false
	}
	id := strconv.Itoa(f.ID)
	clientIP := s.clientIP(r)
	visitor := authLimit{key: authRateKey("link", clientIP, id), max: linkMaxAttempts, window: loginWindow, lockout: loginWindow}
	everyone := authLimit{key: authRateKey("link-file", "", id), max: linkMaxAttemptsPerFile, window: loginWindow, lockout: loginWindow}
	attempt := s.limiter().begin(now, visitor, everyone)
	if !attempt.denied {
		if passwordMatches(r.Context(), []byte(f.LinkPasswordHash), r.PostFormValue("password")) {
			s.limiter().reset(visitor.key)
			s.limiter().refund(everyone)
			return true
		}
		logger.Action("Wrong password for the link of file id=%d from %s", f.ID, clientIP)
	}
	if attempt.denied || attempt.locked {
		setRetryAfterHeader(w, attempt.retryAfter)
		s.renderGate(w, r, f, "Too many failed attempts. Please try again later.", http.StatusTooManyRequests)
		return false
	}
	s.renderGate(w, r, f, "Incorrect password", http.StatusUnauthorized)
	return false
}

// userLock serializes operations on the files of one user.
func (s *Server) userLock(userID int) func() {
	lock := &s.quotaLocks[uint(userID)%uint(len(s.quotaLocks))]
	lock.Lock()
	return lock.Unlock
}

// deleteExpiredFiles removes files whose owners asked for it and whose link has ended.
func (s *Server) deleteExpiredFiles(ctx context.Context, now time.Time) {
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	if database == nil {
		return
	}
	for afterID := 0; ; {
		files, err := db.GetFilesToDelete(ctx, database, now, now.Add(-accessTTL), afterID, expiredFilesBatch)
		if err != nil {
			logger.Error("Failed to look for expired files: %v", err)
			return
		}
		for _, f := range files {
			afterID = f.ID
			s.deleteExpiredFile(ctx, database, f, now)
		}
		if len(files) < expiredFilesBatch {
			return
		}
	}
}

func (s *Server) deleteExpiredFile(ctx context.Context, database *sql.DB, f *db.File, now time.Time) {
	st := s.getProvider(f.StorageType)
	if st == nil {
		return // the drive is disabled or gone; try again when it is back
	}
	// The owner may just have given the link more time.
	defer s.userLock(f.UserID)()
	current, err := db.GetFileByID(ctx, database, f.ID)
	if err != nil || !current.DueForDeletion(now, now.Add(-accessTTL)) {
		return
	}
	if err := st.Delete(ctx, current.StoragePath); err != nil {
		logger.Error("Failed to delete expired file id=%d from storage: %v", f.ID, err)
		return
	}
	if err := db.DeleteFile(ctx, database, f.ID); err != nil {
		logger.Error("Failed to delete expired file id=%d from the database: %v", f.ID, err)
		return
	}
	logger.Info("Deleted file id=%d ('%s') because its link expired", f.ID, current.OriginalName)
}
