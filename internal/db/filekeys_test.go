package db

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fileline/internal/config"
)

func TestFileKeyWrapping(t *testing.T) {
	t.Setenv("FL_DATA_KEY", "")
	SetDataKey(strings.Repeat("a", 64))
	t.Cleanup(func() { SetDataKey("") })
	key, wrapped, err := NewFileKey("OBJ1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := UnwrapFileKey(wrapped, "OBJ1"); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := UnwrapFileKey(wrapped, "OBJ2"); err == nil {
		t.Error("a key was accepted for another file")
	}
	SetDataKey(strings.Repeat("b", 64))
	if _, err := UnwrapFileKey(wrapped, "OBJ1"); err == nil {
		t.Error("a wrong data key was accepted")
	}
	SetDataKey("short")
	if _, _, err := NewFileKey("OBJ1"); err == nil {
		t.Error("a weak data key was accepted")
	}
}

func TestMigrationAddsEncKeyToExistingDatabase(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.sqlite")
	database, err := InitDB(ctx, &config.Config{DBType: "sqlite", SQLiteURL: path})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := Migrate(ctx, database, "sqlite"); err != nil {
		t.Fatal(err)
	}
	// Back to the schema of the previous version, with a file in it.
	for _, q := range []string{
		"ALTER TABLE files DROP COLUMN enc_key",
		"INSERT INTO users (username, password_hash) VALUES ('u', 'x')",
		"INSERT INTO files (original_name, custom_name, url_path, size, storage_type, storage_path, user_id) VALUES ('a', '', 'a', 1, 'local', 'K', 1)",
	} {
		if _, err := database.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := Migrate(ctx, database, "sqlite"); err != nil {
		t.Fatal(err)
	}
	f, err := GetFileByURL(ctx, database, "a")
	if err != nil || f.EncKey != "" {
		t.Fatalf("old file after migration: %+v, %v", f, err)
	}
	for _, p := range []string{path, path + "-wal"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has mode %v", filepath.Base(p), fi.Mode().Perm())
		}
	}
}
