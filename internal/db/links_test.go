package db

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"fileline/internal/config"
)

func TestMigrationAddsLinkColumnsToExistingDatabase(t *testing.T) {
	ctx := context.Background()
	database, err := InitDB(ctx, &config.Config{DBType: "sqlite", SQLiteURL: filepath.Join(t.TempDir(), "old.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := Migrate(ctx, database, "sqlite"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"DROP INDEX idx_files_delete_on_expiry",
		"ALTER TABLE files DROP COLUMN expires_at",
		"ALTER TABLE files DROP COLUMN max_downloads",
		"ALTER TABLE files DROP COLUMN download_count",
		"ALTER TABLE files DROP COLUMN last_download_at",
		"ALTER TABLE files DROP COLUMN delete_on_expiry",
		"ALTER TABLE files DROP COLUMN link_password_hash",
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
	if err != nil {
		t.Fatal(err)
	}
	if f.Gated() || f.LinkEnded() || f.DeleteOnExpiry || f.ExpiryTime() != nil {
		t.Errorf("an old file got restrictions: %+v", f)
	}
	if files, err := GetFilesToDelete(ctx, database, time.Now(), time.Now(), 0, 10); err != nil || len(files) != 0 {
		t.Errorf("old files to delete: %v, %v", files, err)
	}
}
