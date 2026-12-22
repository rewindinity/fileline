package db

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

const totpEncryptedPrefix = "enc:v1:"

var (
	configuredDataKeyMu sync.RWMutex
	configuredDataKey   string
	oldDataKeys         []string // still accepted for decryption, see rekey.go
	fallbackDataKeyOnce sync.Once
	fallbackDataKey     [32]byte
)

// errWrongDataKey means that a secret was encrypted with a data key that is not configured.
var errWrongDataKey = errors.New("encrypted with a different data key")

// SetDataKey sets the in-memory data encryption key loaded from configuration, and the keys used before
// it that are still needed for decryption.
func SetDataKey(k string, old ...string) {
	configuredDataKeyMu.Lock()
	defer configuredDataKeyMu.Unlock()
	configuredDataKey = strings.TrimSpace(k)
	oldDataKeys = append([]string(nil), old...)
}

// currentDataKey returns the data key as configured, or "" when there is none.
func currentDataKey() string {
	if raw := strings.TrimSpace(os.Getenv("FL_DATA_KEY")); raw != "" {
		return raw
	}
	configuredDataKeyMu.RLock()
	defer configuredDataKeyMu.RUnlock()
	return configuredDataKey
}

func parseDataKey(raw string) [32]byte {
	for _, decode := range []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString, base64.RawURLEncoding.DecodeString, hex.DecodeString,
	} {
		if decoded, err := decode(raw); err == nil && len(decoded) == 32 {
			return [32]byte(decoded)
		}
	}
	return sha256.Sum256([]byte("fileline-totp-key-v1:" + raw))
}

// decryptionKeys returns the current data key followed by the old ones.
func decryptionKeys() ([][32]byte, error) {
	current, err := resolveDataKey()
	if err != nil {
		return nil, err
	}
	keys := [][32]byte{current}
	configuredDataKeyMu.RLock()
	defer configuredDataKeyMu.RUnlock()
	for _, raw := range oldDataKeys {
		if raw != "" {
			keys = append(keys, parseDataKey(raw))
		}
	}
	return keys, nil
}

// openSealed decrypts a nonce followed by a ciphertext with whichever data key fits. current reports
// whether that was the current one.
func openSealed(sealed, additionalData []byte, newAEAD func(dataKey [32]byte) (cipher.AEAD, error)) (plaintext []byte, current bool, err error) {
	keys, err := decryptionKeys()
	if err != nil {
		return nil, false, err
	}
	for i, k := range keys {
		aead, err := newAEAD(k)
		if err != nil {
			return nil, false, err
		}
		n := aead.NonceSize()
		if len(sealed) < n {
			return nil, false, errors.New("encrypted secret too short")
		}
		if plaintext, err := aead.Open(nil, sealed[:n], sealed[n:], additionalData); err == nil {
			return plaintext, i == 0, nil
		}
	}
	return nil, false, errWrongDataKey
}

func seal(aead cipher.AEAD, plaintext, additionalData []byte) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, additionalData), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func totpAEAD(dataKey [32]byte) (cipher.AEAD, error) { return newGCM(dataKey[:]) }

func resolveDataKey() ([32]byte, error) {
	if raw := currentDataKey(); raw != "" {
		return parseDataKey(raw), nil
	}

	fallbackDataKeyOnce.Do(func() {
		keyPath := "data/data.key"
		if data, err := os.ReadFile(keyPath); err == nil && len(data) == 32 {
			copy(fallbackDataKey[:], data)
			return
		}
		if _, err := io.ReadFull(rand.Reader, fallbackDataKey[:]); err == nil {
			_ = os.MkdirAll("data", 0o750)
			_ = os.WriteFile(keyPath, fallbackDataKey[:], 0o600)
		}
	})
	return fallbackDataKey, nil
}

// EncryptTOTPSecret encrypts a plaintext TOTP secret using AES-256-GCM.
func EncryptTOTPSecret(plaintext string) (string, error) {
	if plaintext == "" || strings.HasPrefix(plaintext, totpEncryptedPrefix) {
		return plaintext, nil
	}
	key, err := resolveDataKey()
	if err != nil {
		return "", err
	}
	aead, err := totpAEAD(key)
	if err != nil {
		return "", err
	}
	sealed, err := seal(aead, []byte(plaintext), nil)
	if err != nil {
		return "", err
	}
	return totpEncryptedPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// DecryptTOTPSecret decrypts an AES-256-GCM encrypted TOTP secret.
// Unprefixed legacy plaintext values are returned as-is for backwards compatibility.
func DecryptTOTPSecret(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, totpEncryptedPrefix) {
		return stored, nil
	}
	plaintext, _, err := openTOTPSecret(stored)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt TOTP secret: %w", err)
	}
	return plaintext, nil
}

func openTOTPSecret(stored string) (plaintext string, current bool, err error) {
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(stored, totpEncryptedPrefix))
	if err != nil {
		return "", false, fmt.Errorf("invalid encoding: %w", err)
	}
	b, current, err := openSealed(raw, nil, totpAEAD)
	return string(b), current, err
}

const (
	fileKeyPrefix = "v1:"
	fileKeyInfo   = "fileline file key encryption v1"
)

// HasStrongDataKey reports whether a data key was configured that is good enough to protect files:
// 32 encoded bytes or a passphrase of at least 32 characters. The key file FileLine falls back to
// without any configuration does not count, because losing it would lose every encrypted file.
func HasStrongDataKey() bool {
	return len(currentDataKey()) >= 32
}

// fileKeyAEAD derives the key that protects per-file keys. It is separate from the TOTP key.
func fileKeyAEAD(dataKey [32]byte) (cipher.AEAD, error) {
	kek, err := hkdf.Key(sha256.New, dataKey[:], nil, fileKeyInfo, 32)
	if err != nil {
		return nil, err
	}
	return newGCM(kek)
}

var errWeakDataKey = errors.New("file encryption needs a data key of at least 32 characters (data_key or FL_DATA_KEY)")

// NewFileKey generates the encryption key of a new file. Only wrapped may be stored: it is the key
// encrypted with the data key and bound to storagePath.
func NewFileKey(storagePath string) (key []byte, wrapped string, err error) {
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, "", err
	}
	wrapped, err = wrapFileKey(key, storagePath)
	if err != nil {
		return nil, "", err
	}
	return key, wrapped, nil
}

func wrapFileKey(key []byte, storagePath string) (string, error) {
	if !HasStrongDataKey() {
		return "", errWeakDataKey
	}
	dataKey, err := resolveDataKey()
	if err != nil {
		return "", err
	}
	aead, err := fileKeyAEAD(dataKey)
	if err != nil {
		return "", err
	}
	sealed, err := seal(aead, key, []byte(storagePath))
	if err != nil {
		return "", err
	}
	return fileKeyPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// UnwrapFileKey decrypts a key made by NewFileKey.
func UnwrapFileKey(wrapped, storagePath string) ([]byte, error) {
	key, _, err := openFileKey(wrapped, storagePath)
	if errors.Is(err, errWrongDataKey) {
		return nil, fmt.Errorf("file key cannot be decrypted: data_key is not the one the file was encrypted with: %w", err)
	}
	return key, err
}

func openFileKey(wrapped, storagePath string) (key []byte, current bool, err error) {
	encoded, ok := strings.CutPrefix(wrapped, fileKeyPrefix)
	if !ok {
		return nil, false, errors.New("unknown file key format")
	}
	sealed, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, false, fmt.Errorf("invalid file key encoding: %w", err)
	}
	if !HasStrongDataKey() {
		return nil, false, errWeakDataKey
	}
	return openSealed(sealed, []byte(storagePath), fileKeyAEAD)
}

// CheckFileKeys verifies with the newest encrypted file that the configured data key is the right one.
func CheckFileKeys(ctx context.Context, database *sql.DB) error {
	var storagePath, wrapped string
	err := database.QueryRowContext(ctx, "SELECT storage_path, enc_key FROM files WHERE enc_key <> '' ORDER BY id DESC LIMIT 1").Scan(&storagePath, &wrapped)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = UnwrapFileKey(wrapped, storagePath)
	return err
}
