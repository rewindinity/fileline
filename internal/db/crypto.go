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
	fallbackDataKeyOnce sync.Once
	fallbackDataKey     [32]byte
)

// SetDataKey sets the in-memory data encryption key loaded from configuration.
func SetDataKey(k string) {
	configuredDataKeyMu.Lock()
	defer configuredDataKeyMu.Unlock()
	configuredDataKey = strings.TrimSpace(k)
}

func resolveDataKey() ([32]byte, error) {
	raw := strings.TrimSpace(os.Getenv("FL_DATA_KEY"))
	if raw == "" {
		configuredDataKeyMu.RLock()
		raw = configuredDataKey
		configuredDataKeyMu.RUnlock()
	}
	if raw != "" {
		if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
			var k [32]byte
			copy(k[:], decoded)
			return k, nil
		}
		if decoded, err := base64.RawURLEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
			var k [32]byte
			copy(k[:], decoded)
			return k, nil
		}
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == 32 {
			var k [32]byte
			copy(k[:], decoded)
			return k, nil
		}
		return sha256.Sum256([]byte("fileline-totp-key-v1:" + raw)), nil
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
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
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
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(stored, totpEncryptedPrefix))
	if err != nil {
		return "", fmt.Errorf("invalid encrypted TOTP secret encoding: %w", err)
	}
	key, err := resolveDataKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", fmt.Errorf("encrypted TOTP secret too short")
	}
	plaintext, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt TOTP secret: %w", err)
	}
	return string(plaintext), nil
}

const (
	fileKeyPrefix = "v1:"
	fileKeyInfo   = "fileline file key encryption v1"
)

// HasStrongDataKey reports whether a data key was configured that is good enough to protect files:
// 32 encoded bytes or a passphrase of at least 32 characters. The key file FileLine falls back to
// without any configuration does not count, because losing it would lose every encrypted file.
func HasStrongDataKey() bool {
	raw := strings.TrimSpace(os.Getenv("FL_DATA_KEY"))
	if raw == "" {
		configuredDataKeyMu.RLock()
		raw = configuredDataKey
		configuredDataKeyMu.RUnlock()
	}
	return len(raw) >= 32
}

// fileKeyAEAD derives the key that protects per-file keys. It is separate from the TOTP key.
func fileKeyAEAD() (cipher.AEAD, error) {
	if !HasStrongDataKey() {
		return nil, errors.New("file encryption needs a data key of at least 32 characters (data_key or FL_DATA_KEY)")
	}
	dataKey, err := resolveDataKey()
	if err != nil {
		return nil, err
	}
	kek, err := hkdf.Key(sha256.New, dataKey[:], nil, fileKeyInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// NewFileKey generates the encryption key of a new file. Only wrapped may be stored: it is the key
// encrypted with the data key and bound to storagePath.
func NewFileKey(storagePath string) (key []byte, wrapped string, err error) {
	aead, err := fileKeyAEAD()
	if err != nil {
		return nil, "", err
	}
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", err
	}
	sealed := aead.Seal(nonce, nonce, key, []byte(storagePath))
	return key, fileKeyPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// UnwrapFileKey decrypts a key made by NewFileKey.
func UnwrapFileKey(wrapped, storagePath string) ([]byte, error) {
	encoded, ok := strings.CutPrefix(wrapped, fileKeyPrefix)
	if !ok {
		return nil, errors.New("unknown file key format")
	}
	sealed, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid file key encoding: %w", err)
	}
	aead, err := fileKeyAEAD()
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("file key too short")
	}
	key, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(storagePath))
	if err != nil {
		return nil, errors.New("file key cannot be decrypted: data_key is not the one the file was encrypted with")
	}
	return key, nil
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
