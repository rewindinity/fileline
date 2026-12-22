package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"fileline/internal/db"
	"fileline/internal/logger"

	"golang.org/x/crypto/bcrypt"
)

// bcryptSlots bounds how many password checks run at once, so a flood of logins cannot take every CPU
// away from the rest of the server.
var bcryptSlots = make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2))

// passwordMatches compares a password or recovery code with its bcrypt hash.
func passwordMatches(ctx context.Context, hash []byte, password string) bool {
	select {
	case bcryptSlots <- struct{}{}:
		defer func() { <-bcryptSlots }()
	case <-ctx.Done():
		return false
	}
	return bcrypt.CompareHashAndPassword(hash, []byte(password)) == nil
}

// reauthenticate confirms that the person using a session knows the account's password or has its
// authenticator app. Changes that would let a stolen session take over the account require it.
// Attempts are limited per account, because a stolen session can come from any address.
func (s *Server) reauthenticate(r *http.Request, user *db.User, password, totpCode string) (ok bool, retryAfter time.Duration) {
	now := time.Now()
	limit := authLimit{key: authRateKey("reauth", "", strconv.Itoa(user.ID)), max: loginMaxAttempts, window: loginWindow, lockout: loginWindow}
	attempt := s.limiter().begin(now, limit)
	if attempt.denied {
		return false, attempt.retryAfter
	}
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()

	// The request may carry a user loaded before the last change of the credentials.
	fresh, err := db.GetUserByID(r.Context(), database, user.ID)
	if err != nil {
		return false, 0
	}
	if password != "" && passwordMatches(r.Context(), []byte(fresh.PasswordHash), password) {
		ok = true
	}
	if !ok && totpCode != "" && fresh.TOTPSecret != "" {
		if step, valid := matchTOTPStep(totpCode, fresh.TOTPSecret, now); valid {
			consumed, dbErr := db.TryConsumeTOTPStep(r.Context(), database, fresh.Username, step)
			ok = dbErr == nil && consumed
		}
	}
	if ok {
		s.limiter().reset(limit.key)
		return true, 0
	}
	logger.Action("User '%s' failed re-authentication from %s", user.Username, s.clientIP(r))
	if attempt.locked {
		return false, attempt.retryAfter
	}
	return false, 0
}

const (
	deviceCookieName   = "fl_device"
	deviceCookieMaxAge = 365 * 24 * 60 * 60
)

func (s *Server) deviceMAC(id, username string) string {
	s.mu.RLock()
	key := s.cfg.JWTKey
	s.mu.RUnlock()
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte("fileline-device-v1|" + id + "|" + strings.ToLower(username)))
	return hex.EncodeToString(mac.Sum(nil))
}

// knownDevice returns the ID of a browser that has logged in to username before.
func (s *Server) knownDevice(r *http.Request, username string) (string, bool) {
	c, err := r.Cookie(deviceCookieName)
	if err != nil {
		return "", false
	}
	id, mac, ok := strings.Cut(c.Value, ".")
	if !ok || len(id) != 26 || !hmac.Equal([]byte(mac), []byte(s.deviceMAC(id, username))) {
		return "", false
	}
	return id, true
}

// rememberDevice marks this browser as one username has logged in with. The cookie grants no access:
// it only keeps strangers who guess passwords from locking the owner out (see accountLimit).
func (s *Server) rememberDevice(w http.ResponseWriter, r *http.Request, username string) {
	if _, known := s.knownDevice(r, username); known {
		return
	}
	id := rand.Text()
	http.SetCookie(w, &http.Cookie{
		Name:     deviceCookieName,
		Value:    id + "." + s.deviceMAC(id, username),
		Path:     "/login",
		HttpOnly: true,
		Secure:   s.secureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   deviceCookieMaxAge,
	})
}

func (s *Server) secureCookies() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg != nil && (s.cfg.SSL || s.cfg.ReverseProxy)
}

// accountLimit limits guesses for one account from all addresses together. A browser that has logged
// in to the account before gets its own counter, so an attack does not lock out the owner.
func (s *Server) accountLimit(r *http.Request, scope, username string, max int, window time.Duration) authLimit {
	key := authRateKey(scope+"-account", "", username)
	if id, known := s.knownDevice(r, username); known {
		key = authRateKey(scope+"-device", "", id)
	}
	return authLimit{key: key, max: max, window: window, lockout: window}
}
