package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"fileline/internal/config"
	"fileline/internal/db"
	"fileline/internal/logger"
)

// dataKeyChangeTimeout is the time a browser waits for the answer; the change itself is not cut short.
const dataKeyChangeTimeout = 10 * time.Minute

// changeDataKeyHandler replaces the data key with a new random one. The configuration file holds both
// keys until every secret uses the new one, so a crash at any point can be repaired by a restart.
func (s *Server) changeDataKeyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings/storage", http.StatusSeeOther)
		return
	}
	user, err := s.currentUser(r)
	if err != nil || user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if user.Role != "admin" {
		s.render404(w, r)
		return
	}
	back := func(kind, msg string) {
		http.Redirect(w, r, "/settings/storage?"+kind+"="+url.QueryEscape(msg), http.StatusFound)
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form submission", http.StatusBadRequest)
		return
	}
	if ok, retry := s.reauthenticate(r, user, r.PostFormValue("current_password"), strings.TrimSpace(r.PostFormValue("totp_code"))); !ok {
		if retry > 0 {
			back("error", "Too many failed attempts. Please try again later.")
			return
		}
		back("error", "Incorrect current password or 2FA code")
		return
	}
	if !s.dataKeyMu.TryLock() {
		back("error", "The data key is already being changed")
		return
	}
	defer s.dataKeyMu.Unlock()

	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(dataKeyChangeTimeout))
	ctx := context.WithoutCancel(r.Context())

	s.mu.RLock()
	fromEnv, unfinished := s.cfg.DataKeyFromEnv(), s.cfg.DataKeyOld != ""
	s.mu.RUnlock()
	if fromEnv {
		back("error", "The data key comes from the environment and cannot be changed here")
		return
	}
	const notFinished = "Not everything uses the new data key yet. Restart FileLine to finish the change."
	if unfinished {
		// Only one old key fits into the configuration, so the last change has to be complete first.
		if !s.finishDataKeyChange(ctx) {
			back("error", notFinished)
			return
		}
	}
	if err := s.switchDataKey(); err != nil {
		logger.Error("Failed to save a new data key: %v", err)
		back("error", "The new data key could not be saved. Nothing was changed.")
		return
	}
	logger.Info("User '%s' changed the data key from %s", user.Username, s.clientIP(r))
	if !s.finishDataKeyChange(ctx) {
		back("error", notFinished)
		return
	}
	back("success", "Data key changed. Back up the configuration file now.")
}

// switchDataKey makes a new data key the current one, in the configuration file first.
func (s *Server) switchDataKey() error {
	key, err := config.GenerateDataKey()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cfg.DataKey
	s.cfg.DataKey, s.cfg.DataKeyOld = key, old
	if err := s.saveConfigLocked(); err != nil {
		s.cfg.DataKey, s.cfg.DataKeyOld = old, ""
		return err
	}
	db.ReplaceDataKey(key)
	return nil
}

// finishDataKeyChange moves everything to the current data key and then drops the old one from the
// configuration.
func (s *Server) finishDataKeyChange(ctx context.Context) bool {
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	res, err := db.RewrapSecrets(ctx, database)
	if err != nil {
		logger.Error("Changing the data key is not finished, restart to try again: %v", err)
		return false
	}
	logger.Info("Data key change finished: %d 2FA secrets and %d file keys now use the new key", res.TOTPSecrets, res.FileKeys)
	if res.Unreadable > 0 {
		// They were unreadable before as well, so keeping the old key would not help them.
		logger.Error("%d secrets could already not be read with the previous data key and stay unreadable", res.Unreadable)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cfg.DataKeyOld
	s.cfg.DataKeyOld = ""
	if err := s.saveConfigLocked(); err != nil {
		s.cfg.DataKeyOld = old
		logger.Error("Failed to remove the old data key from the configuration: %v", err)
		return false
	}
	return true
}
