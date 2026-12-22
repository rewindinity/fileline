package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"fileline/internal/db"
	"fileline/internal/logger"
)

// API tokens let scripts use the /api/files and /api/upload endpoints and download files. They are sent
// as "Authorization: Bearer flt_...". Only routes wrapped in allowToken or apiAuth accept them, so a
// token never reaches the settings, and it only ever acts on its owner's files, even for admins.

const (
	apiTokenPrefix     = "flt_"
	maxTokensPerUser   = 50
	maxTokenNameLen    = 64
	maxTokenExpiryDays = 3650
	day                = 24 * time.Hour

	scopeRead   = "read"   // list files, statistics, download private files
	scopeUpload = "upload" // add files
	scopeManage = "manage" // edit and delete files
)

var apiTokenScopes = []string{scopeUpload, scopeRead, scopeManage}

// bearerToken returns the API token of a request. Other credentials in the Authorization header are
// ignored, because a reverse proxy may have put them there for itself.
func bearerToken(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	token = strings.TrimSpace(token)
	if !ok || !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(token, apiTokenPrefix) {
		return ""
	}
	return token
}

// hashAPIToken needs no salt or slow hash: tokens have 130 random bits.
func hashAPIToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

var (
	errTokenInvalid = errors.New("Invalid or expired API token")
	errTokenScope   = errors.New("This API token does not have the required permission")
)

// tokenUser returns the owner of the request's API token if it is valid and has scope.
func (s *Server) tokenUser(r *http.Request, scope string) (*db.User, error) {
	token := bearerToken(r)
	if token == "" {
		return nil, errTokenInvalid
	}
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	if database == nil {
		return nil, errTokenInvalid
	}
	t, err := db.GetAPITokenByHash(r.Context(), database, hashAPIToken(token))
	if err != nil || t.Expired() {
		return nil, errTokenInvalid
	}
	owner, err := db.GetUserByID(r.Context(), database, t.UserID)
	if err != nil {
		return nil, errTokenInvalid
	}
	if !slices.Contains(strings.Split(t.Scopes, ","), scope) {
		return nil, errTokenScope
	}
	if err := db.TouchAPIToken(r.Context(), database, t, time.Now()); err != nil {
		logger.Warn("Failed to record the use of API token id=%d: %v", t.ID, err)
	}
	limited := *owner
	limited.Role = "user"
	return &limited, nil
}

// allowToken lets requests with an API token that has scope through to next as the token's owner.
// Requests without a token are left to next, which has to check the session.
func (s *Server) allowToken(scope string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if bearerToken(r) == "" {
			next(w, r)
			return
		}
		user, err := s.tokenUser(r, scope)
		if errors.Is(err, errTokenScope) {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		next(w, r.WithContext(withUser(r.Context(), user)))
	}
}

// apiAuth requires an API token with scope or a session. Unlike requireAuth it answers 401, because
// scripts have no use for a redirect to the login page.
func (s *Server) apiAuth(scope string, next func(http.ResponseWriter, *http.Request, *db.User)) http.HandlerFunc {
	return s.allowToken(scope, func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.parseSession(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r.WithContext(withUser(r.Context(), user)), user)
	})
}

type apiTokenView struct {
	ID                             int
	Name                           string
	Scopes                         []string
	Expired                        bool
	CreatedAt, ExpiresAt, LastUsed *time.Time
}

func unixTime(sec int64) *time.Time {
	if sec == 0 {
		return nil
	}
	t := time.Unix(sec, 0).UTC()
	return &t
}

// apiTokensFor lists the user's tokens for the account page.
func (s *Server) apiTokensFor(r *http.Request, user *db.User) []apiTokenView {
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	tokens, err := db.ListAPITokens(r.Context(), database, user.ID)
	if err != nil {
		logger.Error("Failed to list API tokens: %v", err)
	}
	views := make([]apiTokenView, 0, len(tokens))
	for _, t := range tokens {
		views = append(views, apiTokenView{
			ID: t.ID, Name: t.Name, Scopes: strings.Split(t.Scopes, ","), Expired: t.Expired(),
			CreatedAt: unixTime(t.CreatedAt), ExpiresAt: unixTime(t.ExpiresAt), LastUsed: unixTime(t.LastUsedAt),
		})
	}
	return views
}

func (s *Server) createTokenHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	fail := func(status int, msg string) { respondJSON(w, status, map[string]string{"error": msg}) }
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	var req struct {
		Name            string   `json:"name"`
		Scopes          []string `json:"scopes"`
		ExpiresDays     int      `json:"expires_days"`
		CurrentPassword string   `json:"current_password"`
		TOTPCode        string   `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if isMaxBytesError(err) {
			fail(http.StatusRequestEntityTooLarge, "Request body too large")
			return
		}
		fail(http.StatusBadRequest, "Invalid request")
		return
	}
	name := cleanDisplayText(req.Name)
	if name == "" || len(name) > maxTokenNameLen {
		fail(http.StatusBadRequest, "Invalid token name")
		return
	}
	if req.ExpiresDays < 0 || req.ExpiresDays > maxTokenExpiryDays {
		fail(http.StatusBadRequest, "Invalid expiry time")
		return
	}
	var scopes []string
	for _, scope := range apiTokenScopes {
		if slices.Contains(req.Scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	for _, scope := range req.Scopes {
		if !slices.Contains(apiTokenScopes, scope) {
			scopes = nil
		}
	}
	if len(scopes) == 0 {
		fail(http.StatusBadRequest, "Choose at least one permission")
		return
	}
	user, err := s.currentUser(r)
	if err != nil || user == nil {
		fail(http.StatusUnauthorized, "Unauthorized")
		return
	}
	// A token outlives the session, so a stolen session must not be enough to make one.
	if ok, retry := s.reauthenticate(r, user, req.CurrentPassword, strings.TrimSpace(req.TOTPCode)); !ok {
		if retry > 0 {
			setRetryAfterHeader(w, retry)
			fail(http.StatusTooManyRequests, "Too many failed attempts. Please try again later.")
			return
		}
		fail(http.StatusForbidden, "Incorrect current password or 2FA code")
		return
	}

	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	token := apiTokenPrefix + rand.Text()
	now := time.Now()
	t := &db.APIToken{UserID: user.ID, Name: name, Scopes: strings.Join(scopes, ","), CreatedAt: now.Unix()}
	if req.ExpiresDays > 0 {
		t.ExpiresAt = now.Add(time.Duration(req.ExpiresDays) * day).Unix()
	}
	err = db.CreateAPIToken(r.Context(), database, t, hashAPIToken(token), maxTokensPerUser)
	if errors.Is(err, db.ErrTooManyTokens) {
		fail(http.StatusConflict, "Too many API tokens. Revoke one first.")
		return
	}
	if err != nil {
		logger.Error("Failed to create an API token: %v", err)
		fail(http.StatusInternalServerError, "Internal Server Error")
		return
	}
	logger.Info("User '%s' created the API token '%s' (%s) from %s", user.Username, name, t.Scopes, s.clientIP(r))
	respondJSON(w, http.StatusCreated, map[string]string{"token": token})
}

func (s *Server) deleteTokenHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings/account", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	user, err := s.currentUser(r)
	if err != nil || user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	id := formInt(r, "id", 0)
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	deleted, err := db.DeleteAPIToken(r.Context(), database, id, user.ID)
	if err != nil {
		s.internalError(w, r, "Failed to delete an API token", err)
		return
	}
	if deleted {
		logger.Info("User '%s' revoked the API token id=%d", user.Username, id)
	}
	http.Redirect(w, r, "/settings/account?success=Token+revoked#api-tokens", http.StatusFound)
}
