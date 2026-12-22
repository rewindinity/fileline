package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"fileline/internal/auth"
	"fileline/internal/db"
	"fileline/internal/logger"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp/totp"
)

// formatPasskeysDisplay transforms stored JSON passkeys into a display-friendly slice
func formatPasskeysDisplay(webAuthnData string) []map[string]interface{} {
	var passkeys []auth.Passkey
	if webAuthnData != "" {
		_ = json.Unmarshal([]byte(webAuthnData), &passkeys)
	}
	var passkeysDisplay []map[string]interface{}
	for i, pk := range passkeys {
		name := pk.Name
		if name == "" {
			name = fmt.Sprintf("Passkey %d", i+1)
		}
		passkeysDisplay = append(passkeysDisplay, map[string]interface{}{
			"Index": i + 1,
			"Name":  name,
			"ID":    base64.URLEncoding.EncodeToString(pk.Credential.ID),
		})
	}
	return passkeysDisplay
}

func (s *Server) settingsAccountHandler(w http.ResponseWriter, r *http.Request) {
	user, err := s.currentUser(r)
	if err != nil || user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	username := user.Username
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	passkeysDisplay := formatPasskeysDisplay(user.WebAuthnData)
	successMsg := noticeFrom(r, "success")
	errorMsg := noticeFrom(r, "error")
	s.renderTemplate(w, r, "settings_account.html", map[string]interface{}{
		"Title":          "Account Settings",
		"Username":       username,
		"User":           user,
		"Config":         cfg.SanitizedView(),
		"Passkeys":       passkeysDisplay,
		"APITokens":      s.apiTokensFor(r, user),
		"PasskeyStatus":  s.passkeyStatusFor(r),
		"NetworkEnvLock": networkEnvLocked(),
		"SuccessMessage": successMsg,
		"ErrorMessage":   errorMsg,
	})
}

func (s *Server) totpGenerateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	username, ok := usernameFrom(r.Context())
	if !ok || username == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "FileLine",
		AccountName: username,
	})
	if err != nil {
		s.internalError(w, r, "Failed to generate 2FA TOTP secret", err)
		return
	}
	// Save temporary
	s.totpTempStore.Store(username, key.Secret())
	logger.Action("User '%s' requested new 2FA TOTP secret generation", username)

	respondJSON(w, http.StatusOK, map[string]string{
		"secret": key.Secret(),
		"url":    key.URL(),
	})
}

func (s *Server) totpVerifyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		if isMaxBytesError(err) {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Invalid form submission", http.StatusBadRequest)
		return
	}
	user, err := s.currentUser(r)
	if err != nil || user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	username := user.Username
	code := r.FormValue("code")
	secret, ok := s.totpTempStore.Load(username)
	if !ok {
		http.Redirect(w, r, "/settings/account?error=2FA+session+expired", http.StatusFound)
		return
	}
	step, valid := matchTOTPStep(code, secret, time.Now())
	if !valid {
		logger.Action("User '%s' entered invalid 2FA code during setup", username)
		http.Redirect(w, r, "/settings/account?error=Invalid+code", http.StatusFound)
		return
	}
	// Whoever controls a stolen session must not be able to lock the owner out with their own secret.
	if ok, retry := s.reauthenticate(r, user, r.FormValue("current_password"), ""); !ok {
		s.reauthFailed(w, r, retry)
		return
	}

	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()

	if err := db.UpdateUserAuthData(r.Context(), database, username, secret, user.WebAuthnData); err != nil {
		s.internalError(w, r, "Failed to enable 2FA in database", err)
		return
	}
	// The code just used must not work for a login as well.
	_, _ = db.TryConsumeTOTPStep(r.Context(), database, username, step)
	s.totpTempStore.Delete(username)
	s.setJWTCookie(w, username)
	logger.Action("User '%s' successfully enabled 2FA TOTP", username)
	http.Redirect(w, r, "/settings/account?success=2FA+Enabled+Successfully", http.StatusFound)
}

func (s *Server) totpDisableHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		if isMaxBytesError(err) {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Invalid form submission", http.StatusBadRequest)
		return
	}
	user, err := s.currentUser(r)
	if err != nil || user == nil || user.TOTPSecret == "" {
		http.Redirect(w, r, "/settings/account?error=2FA+is+not+enabled", http.StatusFound)
		return
	}
	username := user.Username
	code := r.FormValue("code")

	if ok, retry := s.reauthenticate(r, user, "", code); !ok {
		if retry > 0 {
			s.reauthFailed(w, r, retry)
			return
		}
		http.Redirect(w, r, "/settings/account?error=Invalid+2FA+code", http.StatusFound)
		return
	}
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	if err := db.UpdateUserAuthData(r.Context(), database, username, "", user.WebAuthnData); err != nil {
		s.internalError(w, r, "Failed to disable 2FA in database", err)
		return
	}
	s.setJWTCookie(w, username)
	logger.Action("User '%s' disabled 2FA TOTP", username)
	http.Redirect(w, r, "/settings/account?success=2FA+Disabled+Successfully", http.StatusFound)
}

// reauthFailed sends the browser back to the account page after reauthenticate refused.
func (s *Server) reauthFailed(w http.ResponseWriter, r *http.Request, retryAfter time.Duration) {
	if retryAfter > 0 {
		http.Redirect(w, r, "/settings/account?error=Too+many+failed+attempts.+Please+try+again+later.", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/settings/account?error=Incorrect+current+password+or+2FA+code", http.StatusFound)
}

func (s *Server) recoveryGenerateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings/account", http.StatusSeeOther)
		return
	}
	isJSON := strings.Contains(r.Header.Get("Accept"), "application/json")
	user, err := s.currentUser(r)
	if err != nil || user == nil {
		if isJSON {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error": "Unauthorized"}`))
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	username := user.Username

	var currentPassword, totpCode string
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var reqData struct {
			CurrentPassword string `json:"current_password"`
			Password        string `json:"password"`
			TOTPCode        string `json:"totp_code"`
			Code            string `json:"code"`
		}
		if err := json.NewDecoder(r.Body).Decode(&reqData); err != nil {
			if isMaxBytesError(err) {
				http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
				return
			}
		} else {
			currentPassword = reqData.CurrentPassword
			if currentPassword == "" {
				currentPassword = reqData.Password
			}
			totpCode = strings.TrimSpace(reqData.TOTPCode)
			if totpCode == "" {
				totpCode = strings.TrimSpace(reqData.Code)
			}
		}
	} else {
		if err := r.ParseForm(); err != nil {
			if isMaxBytesError(err) {
				http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "Invalid form submission", http.StatusBadRequest)
			return
		}
		currentPassword = r.FormValue("current_password")
		if currentPassword == "" {
			currentPassword = r.FormValue("password")
		}
		totpCode = strings.TrimSpace(r.FormValue("totp_code"))
		if totpCode == "" {
			totpCode = strings.TrimSpace(r.FormValue("code"))
		}
	}

	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()

	if ok, retry := s.reauthenticate(r, user, currentPassword, totpCode); !ok {
		if !isJSON {
			s.reauthFailed(w, r, retry)
			return
		}
		if retry > 0 {
			setRetryAfterHeader(w, retry)
			respondJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many failed attempts"})
			return
		}
		respondJSON(w, http.StatusForbidden, map[string]string{"error": "Re-authentication required (provide current password or 2FA code)"})
		return
	}

	recoveryCode, recoveryHash, err := generateRecoveryCode()
	if err != nil {
		s.internalError(w, r, "Failed to generate recovery code", err)
		return
	}

	if err := db.UpdateRecoveryCode(r.Context(), database, username, recoveryHash); err != nil {
		s.internalError(w, r, "Failed to update recovery code in database", err)
		return
	}

	logger.Action("User '%s' generated a new recovery code", username)

	if isJSON {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":        "ok",
			"recovery_code": recoveryCode,
		})
		return
	}

	s.recoveryCodeStore.Store(username, recoveryCode)
	http.Redirect(w, r, "/settings/account?success=Recovery+code+generated+successfully", http.StatusFound)
}

func (s *Server) recoveryAckHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	if username, ok := usernameFrom(r.Context()); ok && username != "" {
		s.recoveryCodeStore.Delete(username)
	}
	respondJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) webAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	dbUser, err := s.currentUser(r)
	if err != nil || dbUser == nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
	// A passkey is a permanent way in, so a session alone is not enough to add one.
	var proof struct {
		CurrentPassword string `json:"current_password"`
		TOTPCode        string `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&proof); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	if ok, retry := s.reauthenticate(r, dbUser, proof.CurrentPassword, proof.TOTPCode); !ok {
		if retry > 0 {
			setRetryAfterHeader(w, retry)
			http.Error(w, "Too many failed attempts", http.StatusTooManyRequests)
			return
		}
		http.Error(w, "Incorrect current password or 2FA code", http.StatusForbidden)
		return
	}

	s.mu.RLock()
	secure := s.cfg != nil && (s.cfg.SSL || s.cfg.ReverseProxy)
	s.mu.RUnlock()

	user := auth.NewWebAuthnUser(dbUser)
	wa := s.getWebAuthn()
	if wa == nil {
		webAuthnUnavailable(w)
		return
	}
	var exclusions []protocol.CredentialDescriptor
	for _, c := range user.WebAuthnCredentials() {
		exclusions = append(exclusions, c.Descriptor())
	}
	options, sessionData, err := wa.BeginRegistration(
		user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(exclusions),
	)
	if err != nil {
		s.internalError(w, r, "WebAuthn BeginRegistration failed", err)
		return
	}
	sessionID := generateRandomSessionID()
	s.webAuthnTempStore.Store(sessionID, *sessionData)
	http.SetCookie(w, &http.Cookie{
		Name:     "wa_session",
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   300,
	})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(options)
}

func (s *Server) webAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	dbUser, err := s.currentUser(r)
	if err != nil || dbUser == nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
	username := dbUser.Username
	cookie, err := r.Cookie("wa_session")
	if err != nil {
		http.Error(w, "Session expired", http.StatusBadRequest)
		return
	}

	sessionData, ok := s.webAuthnTempStore.LoadAndDelete(cookie.Value)
	if !ok {
		http.Error(w, "Session expired", http.StatusBadRequest)
		return
	}
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	user := auth.NewWebAuthnUser(dbUser)
	wa := s.getWebAuthn()
	if wa == nil {
		webAuthnUnavailable(w)
		return
	}
	credential, err := wa.FinishRegistration(user, sessionData, r)
	if err != nil {
		if isMaxBytesError(err) {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		logger.Action("Failed passkey registration for user '%s' from %s: %v", username, s.clientIP(r), err)
		http.Error(w, "Invalid passkey registration", http.StatusBadRequest)
		return
	}
	passkeyName := cleanPasskeyName(r.URL.Query().Get("name"))
	if passkeyName == "" {
		passkeyName = "Passkey " + time.Now().Format("2006-01-02 15:04")
	}
	var passkeys []auth.Passkey
	if dbUser.WebAuthnData != "" {
		_ = json.Unmarshal([]byte(dbUser.WebAuthnData), &passkeys)
	}
	newPasskey := auth.Passkey{
		Credential: *credential,
		Name:       passkeyName,
	}
	passkeys = append(passkeys, newPasskey)
	credsJSON, _ := json.Marshal(passkeys)
	if err := db.UpdateWebAuthnData(r.Context(), database, username, string(credsJSON)); err != nil {
		s.internalError(w, r, "Failed to save credential to database", err)
		return
	}
	s.webAuthnTempStore.Delete(cookie.Value)
	logger.Action("User '%s' registered new passkey credential '%s'", username, passkeyName)
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"ok"}`))
}

func cleanPasskeyName(name string) string {
	runes := []rune(cleanDisplayText(name))
	return string(runes[:min(len(runes), maxPasskeyNameLength)])
}

func (s *Server) webAuthnRenameHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings/account", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	user, err := s.currentUser(r)
	if err != nil || user == nil || user.WebAuthnData == "" {
		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error": "User or passkeys not found"}`))
			return
		}
		http.Redirect(w, r, "/settings/account?error=User+or+passkeys+not+found", http.StatusFound)
		return
	}
	username := user.Username

	var idToRename, newName string
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var reqData struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&reqData); err != nil {
			if isMaxBytesError(err) {
				http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
				return
			}
		} else {
			idToRename = reqData.ID
			newName = cleanPasskeyName(reqData.Name)
		}
	} else {
		if err := r.ParseForm(); err != nil {
			if isMaxBytesError(err) {
				http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "Invalid form submission", http.StatusBadRequest)
			return
		}
		idToRename = r.FormValue("id")
		newName = cleanPasskeyName(r.FormValue("name"))
	}

	isJSON := strings.Contains(r.Header.Get("Accept"), "application/json")

	if idToRename == "" {
		if isJSON {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error": "Missing passkey id"}`))
			return
		}
		http.Redirect(w, r, "/settings/account?error=Missing+passkey+id", http.StatusFound)
		return
	}

	if newName == "" {
		newName = "Passkey " + time.Now().Format("2006-01-02 15:04")
	}

	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()

	var passkeys []auth.Passkey
	if err := json.Unmarshal([]byte(user.WebAuthnData), &passkeys); err != nil {
		if isJSON {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"error": "Failed to parse passkeys"}`))
			return
		}
		http.Redirect(w, r, "/settings/account?error=Failed+to+parse+passkeys", http.StatusFound)
		return
	}

	renamed := false
	for i := range passkeys {
		encodedID := base64.URLEncoding.EncodeToString(passkeys[i].Credential.ID)
		if encodedID == idToRename {
			passkeys[i].Name = newName
			renamed = true
			break
		}
	}

	if !renamed {
		if isJSON {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error": "Passkey not found"}`))
			return
		}
		http.Redirect(w, r, "/settings/account?error=Passkey+not+found", http.StatusFound)
		return
	}

	updatedJSON, err := json.Marshal(passkeys)
	if err != nil {
		s.internalError(w, r, "Failed to encode updated passkeys", err)
		return
	}

	if err := db.UpdateWebAuthnData(r.Context(), database, username, string(updatedJSON)); err != nil {
		s.internalError(w, r, "Failed to update passkey name in database", err)
		return
	}

	logger.Action("User '%s' renamed passkey id '%s' to '%s'", username, idToRename, newName)

	if isJSON {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status": "ok",
			"name":   newName,
		})
		return
	}
	http.Redirect(w, r, "/settings/account?success=Passkey+renamed+successfully", http.StatusFound)
}

func (s *Server) webAuthnDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	isJSON := strings.Contains(r.Header.Get("Accept"), "application/json")
	user, err := s.currentUser(r)
	if err != nil || user == nil || user.WebAuthnData == "" {
		if isJSON {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error": "User or passkeys not found"}`))
			return
		}
		http.Redirect(w, r, "/settings/account?error=User+or+passkeys+not+found", http.StatusFound)
		return
	}
	username := user.Username

	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	var idToDelete string
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var reqData struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&reqData); err != nil {
			if isMaxBytesError(err) {
				http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
				return
			}
		} else {
			idToDelete = reqData.ID
		}
	} else {
		if err := r.ParseForm(); err != nil {
			if isMaxBytesError(err) {
				http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "Invalid form submission", http.StatusBadRequest)
			return
		}
		idToDelete = r.FormValue("id")
	}

	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	var passkeys []auth.Passkey
	if err := json.Unmarshal([]byte(user.WebAuthnData), &passkeys); err != nil {
		if isJSON {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"error": "Failed to parse passkeys"}`))
			return
		}
		http.Redirect(w, r, "/settings/account?error=Failed+to+parse+passkeys", http.StatusFound)
		return
	}
	var updatedPasskeys []auth.Passkey
	deleted := false
	for _, pk := range passkeys {
		encodedID := base64.URLEncoding.EncodeToString(pk.Credential.ID)
		if encodedID == idToDelete {
			deleted = true
			continue
		}
		updatedPasskeys = append(updatedPasskeys, pk)
	}
	if !deleted {
		if isJSON {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error": "Passkey not found"}`))
			return
		}
		http.Redirect(w, r, "/settings/account?error=Passkey+not+found", http.StatusFound)
		return
	}
	var updatedJSON []byte
	if len(updatedPasskeys) > 0 {
		updatedJSON, _ = json.Marshal(updatedPasskeys)
	} else {
		updatedJSON = []byte("[]")
	}
	if err := db.UpdateWebAuthnData(r.Context(), database, username, string(updatedJSON)); err != nil {
		s.internalError(w, r, "Failed to delete passkey in database", err)
		return
	}
	logger.Action("User '%s' deleted passkey id '%s'", username, idToDelete)

	if isJSON {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status": "ok"}`))
		return
	}
	http.Redirect(w, r, "/settings/account?success=Passkey+deleted+successfully", http.StatusFound)
}
