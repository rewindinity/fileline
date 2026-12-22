package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// EmbedConfig holds personal media preview / Discord embed preferences for a user.
type EmbedConfig struct {
	Enabled        bool   `json:"enabled"`
	SocialMedia    bool   `json:"social_media"`
	DirectVisit    bool   `json:"direct_visit"`
	Color          string `json:"color"`
	UseAccentColor bool   `json:"use_accent_color"`
	SiteName       string `json:"site_name"`
	CustomText     string `json:"custom_text"`
	ShowTitle      bool   `json:"show_title"`
	ShowSize       bool   `json:"show_size"`
	ShowDate       bool   `json:"show_date"`
	ShowAuthor     bool   `json:"show_author"`
}

// DefaultEmbedConfig returns the default personal embed configuration (plain URL by default).
func DefaultEmbedConfig() EmbedConfig {
	return EmbedConfig{
		Enabled:        false,
		SocialMedia:    true,
		DirectVisit:    true,
		Color:          "#1d9bf0",
		UseAccentColor: false,
		SiteName:       "FileLine",
		CustomText:     "",
		ShowTitle:      true,
		ShowSize:       true,
		ShowDate:       true,
		ShowAuthor:     true,
	}
}

// ParseEmbedConfig parses JSON-serialized embed config or returns defaults.
func ParseEmbedConfig(raw string) EmbedConfig {
	cfg := DefaultEmbedConfig()
	if raw == "" {
		return cfg
	}
	var rawMap map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &rawMap); err == nil {
		_ = json.Unmarshal([]byte(raw), &cfg)
		// Backward compatibility: if enabled was set but social_media and direct_visit were not in JSON
		_, hasSocial := rawMap["social_media"]
		_, hasDirect := rawMap["direct_visit"]
		if !hasSocial && !hasDirect && cfg.Enabled {
			cfg.SocialMedia = true
			cfg.DirectVisit = true
		}
	}
	if cfg.Color == "" {
		cfg.Color = "#1d9bf0"
	}
	return cfg
}

// User represents a user account record in the database.
type User struct {
	ID               int
	Username         string
	PasswordHash     string
	Role             string
	TOTPSecret       string
	LastTOTPStep     int64
	SessionVersion   int
	WebAuthnData     string
	StorageQuotaMB   int
	Theme            string
	Accent           string
	Language         string
	RecoveryCodeHash string
	EmbedConfigJSON  string
	EmbedConfig      EmbedConfig
}

// HasAdmin checks if there is at least one admin user in the database.
func HasAdmin(ctx context.Context, db *sql.DB) (bool, error) {
	var count int
	err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE role = 'admin'").Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// ErrAdminAlreadyExists is returned when CreateAdmin is called after an admin already exists.
var ErrAdminAlreadyExists = fmt.Errorf("admin user already exists")

// CreateAdmin atomically creates the initial admin user only if no admin currently exists.
func CreateAdmin(ctx context.Context, db *sql.DB, username, passwordHash string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		"INSERT INTO users (username, password_hash, role) SELECT $1, $2, 'admin' WHERE NOT EXISTS (SELECT 1 FROM users WHERE role = 'admin')",
		username, passwordHash)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrAdminAlreadyExists
	}
	return tx.Commit()
}

// GetUserByUsername retrieves a user by username.
func GetUserByUsername(ctx context.Context, db *sql.DB, username string) (*User, error) {
	u := &User{Username: username, EmbedConfig: DefaultEmbedConfig()}
	var totp, webauthn, theme, accent, language, recoveryCodeHash, embedConfig sql.NullString
	var quota, lastStep, sessionVer sql.NullInt64
	err := queryRowCached(ctx, db, "SELECT id, password_hash, role, totp_secret, webauthn_data, storage_quota_mb, theme, accent, language, recovery_code_hash, embed_config, last_totp_step, COALESCE(session_version, 0) FROM users WHERE username = $1", username).
		Scan(&u.ID, &u.PasswordHash, &u.Role, &totp, &webauthn, &quota, &theme, &accent, &language, &recoveryCodeHash, &embedConfig, &lastStep, &sessionVer)
	if err != nil {
		return nil, err
	}
	if totp.Valid && totp.String != "" {
		decrypted, decErr := DecryptTOTPSecret(totp.String)
		if decErr != nil {
			return nil, decErr
		}
		u.TOTPSecret = decrypted
	}
	if lastStep.Valid {
		u.LastTOTPStep = lastStep.Int64
	}
	if sessionVer.Valid {
		u.SessionVersion = int(sessionVer.Int64)
	}
	if webauthn.Valid {
		u.WebAuthnData = webauthn.String
	}
	if quota.Valid {
		u.StorageQuotaMB = int(quota.Int64)
	}
	if theme.Valid {
		u.Theme = theme.String
	}
	if accent.Valid {
		u.Accent = accent.String
	}
	if language.Valid {
		u.Language = language.String
	}
	if recoveryCodeHash.Valid {
		u.RecoveryCodeHash = recoveryCodeHash.String
	}
	if embedConfig.Valid {
		u.EmbedConfigJSON = embedConfig.String
		u.EmbedConfig = ParseEmbedConfig(embedConfig.String)
	}
	return u, nil
}

// UpdateUserAuthData updates a user's TOTP (encrypted at rest with AES-256-GCM) and WebAuthn data,
// and resets last_totp_step and increments session_version when the TOTP secret changes.
func UpdateUserAuthData(ctx context.Context, db *sql.DB, username, totpSecret, webAuthnData string) error {
	secretWrites.RLock()
	defer secretWrites.RUnlock()
	var currentStored sql.NullString
	var currentPlain string
	if err := db.QueryRowContext(ctx, "SELECT totp_secret FROM users WHERE username = $1", username).Scan(&currentStored); err == nil && currentStored.Valid && currentStored.String != "" {
		if dec, decErr := DecryptTOTPSecret(currentStored.String); decErr == nil {
			currentPlain = dec
		} else {
			currentPlain = currentStored.String
		}
	}
	totpChanged := currentPlain != totpSecret
	var storedSecret string
	if totpSecret != "" {
		enc, err := EncryptTOTPSecret(totpSecret)
		if err != nil {
			return err
		}
		storedSecret = enc
	}
	if totpChanged {
		_, err := db.ExecContext(ctx,
			"UPDATE users SET session_version = COALESCE(session_version, 0) + 1, totp_secret = $1, webauthn_data = $2, last_totp_step = 0 WHERE username = $3",
			storedSecret, webAuthnData, username)
		return err
	}
	_, err := db.ExecContext(ctx,
		"UPDATE users SET totp_secret = $1, webauthn_data = $2 WHERE username = $3",
		storedSecret, webAuthnData, username)
	return err
}

// UpdateWebAuthnData stores a user's passkeys. It leaves the TOTP columns alone, so it can neither
// restore a secret that was changed meanwhile nor make a used code valid again.
func UpdateWebAuthnData(ctx context.Context, db *sql.DB, username, webAuthnData string) error {
	_, err := db.ExecContext(ctx, "UPDATE users SET webauthn_data = $1 WHERE username = $2", webAuthnData, username)
	return err
}

// TryConsumeTOTPStep atomically records a used TOTP time-step for username only if step > last_totp_step.
func TryConsumeTOTPStep(ctx context.Context, db *sql.DB, username string, step int64) (bool, error) {
	res, err := db.ExecContext(ctx, "UPDATE users SET last_totp_step = $1 WHERE username = $2 AND COALESCE(last_totp_step, 0) < $1", step, username)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// UpdatePassword updates a user's password and increments session_version to revoke existing sessions.
func UpdatePassword(ctx context.Context, db *sql.DB, username, passwordHash string) error {
	_, err := db.ExecContext(ctx, "UPDATE users SET password_hash = $1, session_version = COALESCE(session_version, 0) + 1 WHERE username = $2", passwordHash, username)
	return err
}

// ResetPasswordWithRecoveryRotation atomically updates a user's password, rotates recovery_code_hash, and increments session_version inside a single transaction.
func ResetPasswordWithRecoveryRotation(ctx context.Context, db *sql.DB, username, passwordHash, newRecoveryCodeHash string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		"UPDATE users SET password_hash = $1, recovery_code_hash = $2, session_version = COALESCE(session_version, 0) + 1 WHERE username = $3",
		passwordHash, newRecoveryCodeHash, username,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// IncrementSessionVersion increments a user's session_version to revoke all active JWT sessions.
func IncrementSessionVersion(ctx context.Context, db *sql.DB, username string) error {
	_, err := db.ExecContext(ctx, "UPDATE users SET session_version = COALESCE(session_version, 0) + 1 WHERE username = $1", username)
	return err
}

// UpdateRecoveryCode updates a user's recovery code hash.
func UpdateRecoveryCode(ctx context.Context, db *sql.DB, username, recoveryCodeHash string) error {
	_, err := db.ExecContext(ctx, "UPDATE users SET recovery_code_hash = $1 WHERE username = $2", recoveryCodeHash, username)
	return err
}

// GetUserByID retrieves a user by ID.
func GetUserByID(ctx context.Context, db *sql.DB, id int) (*User, error) {
	u := &User{ID: id, EmbedConfig: DefaultEmbedConfig()}
	var totp, webauthn, theme, accent, recoveryCodeHash, embedConfig sql.NullString
	var quota, sessionVer sql.NullInt64
	err := queryRowCached(ctx, db, "SELECT username, password_hash, role, totp_secret, webauthn_data, storage_quota_mb, theme, accent, recovery_code_hash, embed_config, COALESCE(session_version, 0) FROM users WHERE id = $1", id).
		Scan(&u.Username, &u.PasswordHash, &u.Role, &totp, &webauthn, &quota, &theme, &accent, &recoveryCodeHash, &embedConfig, &sessionVer)
	if err != nil {
		return nil, err
	}
	if sessionVer.Valid {
		u.SessionVersion = int(sessionVer.Int64)
	}
	if totp.Valid && totp.String != "" {
		decrypted, decErr := DecryptTOTPSecret(totp.String)
		if decErr != nil {
			return nil, decErr
		}
		u.TOTPSecret = decrypted
	}
	if webauthn.Valid {
		u.WebAuthnData = webauthn.String
	}
	if quota.Valid {
		u.StorageQuotaMB = int(quota.Int64)
	}
	if theme.Valid {
		u.Theme = theme.String
	}
	if accent.Valid {
		u.Accent = accent.String
	}
	if recoveryCodeHash.Valid {
		u.RecoveryCodeHash = recoveryCodeHash.String
	}
	if embedConfig.Valid {
		u.EmbedConfigJSON = embedConfig.String
		u.EmbedConfig = ParseEmbedConfig(embedConfig.String)
	}
	return u, nil
}

// GetAllUsers retrieves all users without sensitive password hashes.
func GetAllUsers(ctx context.Context, database *sql.DB) ([]*User, error) {
	rows, err := queryCached(ctx, database, "SELECT id, username, role, storage_quota_mb FROM users ORDER BY id ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []*User
	for rows.Next() {
		u := &User{}
		var quota sql.NullInt64
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &quota); err != nil {
			return nil, err
		}
		if quota.Valid {
			u.StorageQuotaMB = int(quota.Int64)
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// CreateSubuser creates a new user.
func CreateSubuser(ctx context.Context, database *sql.DB, username, passwordHash string, quotaMB int) error {
	_, err := database.ExecContext(ctx, "INSERT INTO users (username, password_hash, role, storage_quota_mb) VALUES ($1, $2, 'user', $3)", username, passwordHash, quotaMB)
	return err
}

// UpdateUserQuota updates a user's storage quota in megabytes.
func UpdateUserQuota(ctx context.Context, db *sql.DB, username string, quotaMB int) error {
	_, err := db.ExecContext(ctx, "UPDATE users SET storage_quota_mb = $1 WHERE username = $2", quotaMB, username)
	return err
}

// DeleteUser deletes a user and cleans up their database records (file_reads, files, and users).
func DeleteUser(ctx context.Context, database *sql.DB, username string) error {
	u, err := GetUserByUsername(ctx, database, username)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if u.Role == "admin" {
		return errors.New("cannot delete admin user")
	}

	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, "DELETE FROM file_reads WHERE file_id IN (SELECT id FROM files WHERE user_id = $1)", u.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM files WHERE user_id = $1", u.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM api_tokens WHERE user_id = $1", u.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM users WHERE id = $1 AND role != 'admin'", u.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateUserTheme updates a user's theme and accent preference.
func UpdateUserTheme(ctx context.Context, db *sql.DB, username, theme, accent string) error {
	_, err := db.ExecContext(ctx, "UPDATE users SET theme = $1, accent = $2 WHERE username = $3", theme, accent, username)
	return err
}

// UpdateUserLanguage updates a user's language preference.
func UpdateUserLanguage(ctx context.Context, db *sql.DB, username, language string) error {
	_, err := db.ExecContext(ctx, "UPDATE users SET language = $1 WHERE username = $2", language, username)
	return err
}

// UpdateUserEmbedConfig updates a user's personal media preview / embed configuration.
func UpdateUserEmbedConfig(ctx context.Context, db *sql.DB, username string, cfg EmbedConfig) error {
	if cfg.Enabled && !cfg.SocialMedia && !cfg.DirectVisit {
		cfg.SocialMedia = true
		cfg.DirectVisit = true
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, "UPDATE users SET embed_config = $1 WHERE username = $2", string(data), username)
	return err
}
