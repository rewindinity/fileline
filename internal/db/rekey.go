package db

import (
	"context"
	"database/sql"
	"errors"
	"sync"
)

// Changing the data key: from the moment the new key is set, everything is encrypted with it, while the
// old key can still decrypt. RewrapSecrets then encrypts what is left with the new key. A crash in
// between loses nothing as long as both keys are still configured.

// secretWrites makes sure that nothing encrypted with the old key is stored once ReplaceDataKey has
// returned: whoever stores a secret holds it for reading from encrypting until the row is written.
var secretWrites sync.RWMutex

// ReplaceDataKey switches to a new data key. The previous one keeps decrypting until the process ends,
// because uploads in progress have file keys encrypted with it.
func ReplaceDataKey(newKey string) {
	secretWrites.Lock()
	defer secretWrites.Unlock()
	configuredDataKeyMu.Lock()
	defer configuredDataKeyMu.Unlock()
	oldDataKeys = append([]string{configuredDataKey}, oldDataKeys...)
	configuredDataKey = newKey
}

// RewrapResult counts what RewrapSecrets did.
type RewrapResult struct {
	TOTPSecrets int
	FileKeys    int
	// Unreadable secrets cannot be decrypted with any known key. They were left as they are.
	Unreadable int
}

const rewrapBatch = 500

// RewrapSecrets encrypts all 2FA secrets and file keys that still use an old data key with the current
// one. File contents do not change. It can be repeated after an error and runs next to normal use.
func RewrapSecrets(ctx context.Context, database *sql.DB) (RewrapResult, error) {
	var res RewrapResult
	var err error
	if res.TOTPSecrets, err = rewrapColumn(ctx, database, &res,
		"SELECT id, totp_secret, '' FROM users WHERE totp_secret LIKE 'enc:v1:%' AND id > $1 ORDER BY id LIMIT $2",
		"UPDATE users SET totp_secret = $1 WHERE id = $2 AND totp_secret = $3",
		func(stored, _ string) (string, error) { return rewrapTOTPSecret(stored) }); err != nil {
		return res, err
	}
	res.FileKeys, err = rewrapColumn(ctx, database, &res,
		"SELECT id, enc_key, storage_path FROM files WHERE enc_key <> '' AND id > $1 ORDER BY id LIMIT $2",
		"UPDATE files SET enc_key = $1 WHERE id = $2 AND enc_key = $3",
		rewrapFileKey)
	return res, err
}

type storedSecret struct {
	id                  int
	stored, storagePath string
}

func rewrapColumn(ctx context.Context, database *sql.DB, res *RewrapResult, selectQuery, updateQuery string, rewrap func(stored, storagePath string) (string, error)) (changed int, err error) {
	for afterID := 0; ; {
		batch, err := readSecrets(ctx, database, selectQuery, afterID)
		if err != nil {
			return changed, err
		}
		n, err := rewrapSecrets(ctx, database, res, batch, updateQuery, rewrap)
		changed += n
		if err != nil || len(batch) < rewrapBatch {
			return changed, err
		}
		afterID = batch[len(batch)-1].id
	}
}

func readSecrets(ctx context.Context, database *sql.DB, query string, afterID int) ([]storedSecret, error) {
	rows, err := database.QueryContext(ctx, query, afterID, rewrapBatch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var batch []storedSecret
	for rows.Next() {
		var s storedSecret
		if err := rows.Scan(&s.id, &s.stored, &s.storagePath); err != nil {
			return nil, err
		}
		batch = append(batch, s)
	}
	return batch, rows.Err()
}

func rewrapSecrets(ctx context.Context, database *sql.DB, res *RewrapResult, batch []storedSecret, updateQuery string, rewrap func(stored, storagePath string) (string, error)) (int, error) {
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	changed, unreadable := 0, 0
	for _, s := range batch {
		fresh, err := rewrap(s.stored, s.storagePath)
		if errors.Is(err, errWrongDataKey) {
			unreadable++
			continue
		}
		if err != nil {
			return 0, err
		}
		if fresh == s.stored {
			continue
		}
		// The condition skips secrets that were changed meanwhile: they already use the new key.
		if _, err := tx.ExecContext(ctx, updateQuery, fresh, s.id, s.stored); err != nil {
			return 0, err
		}
		changed++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	res.Unreadable += unreadable
	return changed, nil
}

// rewrapTOTPSecret returns stored encrypted with the current data key, unchanged if it already is.
func rewrapTOTPSecret(stored string) (string, error) {
	plaintext, current, err := openTOTPSecret(stored)
	if err != nil || current {
		return stored, err
	}
	return EncryptTOTPSecret(plaintext)
}

// rewrapFileKey returns wrapped encrypted with the current data key, unchanged if it already is.
func rewrapFileKey(wrapped, storagePath string) (string, error) {
	key, current, err := openFileKey(wrapped, storagePath)
	if err != nil || current {
		return wrapped, err
	}
	return wrapFileKey(key, storagePath)
}
