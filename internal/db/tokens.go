package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// APIToken lets scripts act for a user. The token itself is not stored, only its SHA-256 hash.
// Times are Unix seconds, 0 for never.
type APIToken struct {
	ID         int
	UserID     int
	Name       string
	Scopes     string // comma-separated
	CreatedAt  int64
	ExpiresAt  int64
	LastUsedAt int64
}

// Expired reports whether the token has reached its expiry date.
func (t *APIToken) Expired() bool { return t.ExpiresAt > 0 && t.ExpiresAt <= time.Now().Unix() }

// ErrTooManyTokens is returned by CreateAPIToken when the user has reached the limit.
var ErrTooManyTokens = errors.New("too many API tokens")

// tokenTouchInterval limits how often the time of the last use is written.
const tokenTouchInterval = 60

// CreateAPIToken stores a token unless the user already has limit of them.
func CreateAPIToken(ctx context.Context, db *sql.DB, t *APIToken, hash string, limit int) error {
	res, err := db.ExecContext(ctx, `INSERT INTO api_tokens (user_id, name, token_hash, scopes, created_at, expires_at)
		SELECT u.id, $1, $2, $3, $4, $5 FROM users u
		WHERE u.id = $6 AND (SELECT COUNT(*) FROM api_tokens WHERE user_id = $6) < $7`,
		t.Name, hash, t.Scopes, t.CreatedAt, t.ExpiresAt, t.UserID, limit)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrTooManyTokens
	}
	return nil
}

// GetAPITokenByHash returns the token with this hash, sql.ErrNoRows if there is none.
func GetAPITokenByHash(ctx context.Context, db *sql.DB, hash string) (*APIToken, error) {
	t := &APIToken{}
	err := queryRowCached(ctx, db, "SELECT id, user_id, name, scopes, created_at, expires_at, last_used_at FROM api_tokens WHERE token_hash = $1", hash).
		Scan(&t.ID, &t.UserID, &t.Name, &t.Scopes, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt)
	if err != nil {
		return nil, err
	}
	return t, nil
}

// ListAPITokens returns the tokens of a user, newest first.
func ListAPITokens(ctx context.Context, db *sql.DB, userID int) ([]*APIToken, error) {
	rows, err := db.QueryContext(ctx, "SELECT id, user_id, name, scopes, created_at, expires_at, last_used_at FROM api_tokens WHERE user_id = $1 ORDER BY id DESC", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tokens []*APIToken
	for rows.Next() {
		t := &APIToken{}
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.Scopes, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt); err != nil {
			return nil, err
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

// TouchAPIToken records that t was used, at most once a minute.
func TouchAPIToken(ctx context.Context, db *sql.DB, t *APIToken, now time.Time) error {
	if now.Unix()-t.LastUsedAt < tokenTouchInterval {
		return nil
	}
	_, err := db.ExecContext(ctx, "UPDATE api_tokens SET last_used_at = $1 WHERE id = $2 AND last_used_at < $1", now.Unix(), t.ID)
	return err
}

// DeleteAPIToken deletes a token of a user and reports whether there was one.
func DeleteAPIToken(ctx context.Context, db *sql.DB, id, userID int) (bool, error) {
	res, err := db.ExecContext(ctx, "DELETE FROM api_tokens WHERE id = $1 AND user_id = $2", id, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
