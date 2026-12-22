package db

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"fileline/internal/config"
)

func TestRewrapSecrets(t *testing.T) {
	t.Setenv("FL_DATA_KEY", "")
	t.Cleanup(func() { SetDataKey("") })
	oldKey, newKey := strings.Repeat("a", 64), strings.Repeat("b", 40)
	ctx := context.Background()
	database, err := InitDB(ctx, &config.Config{DBType: "sqlite", SQLiteURL: filepath.Join(t.TempDir(), "db.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := Migrate(ctx, database, "sqlite"); err != nil {
		t.Fatal(err)
	}
	insert := func(i int, wrapped string) {
		t.Helper()
		_, err := database.Exec("INSERT INTO files (original_name, custom_name, url_path, size, storage_type, storage_path, user_id, enc_key) VALUES ('a', '', $1, 1, 'local', $1, 1, $2)", fmt.Sprintf("K%d", i), wrapped)
		if err != nil {
			t.Fatal(err)
		}
	}
	const files = 2*rewrapBatch + 1
	keys := make([]string, files)
	SetDataKey(oldKey)
	for i := range files {
		key, wrapped, err := NewFileKey(fmt.Sprintf("K%d", i))
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = string(key)
		insert(i, wrapped)
	}
	insert(files, "") // not encrypted
	enc, _ := EncryptTOTPSecret("SECRET")
	database.Exec("INSERT INTO users (username, password_hash, totp_secret) VALUES ('u', 'x', $1), ('legacy', 'x', 'PLAIN'), ('none', 'x', '')", enc)

	// A lost key does not stop the others from changing.
	SetDataKey(strings.Repeat("z", 64))
	_, lost, _ := NewFileKey("KLOST")
	database.Exec("INSERT INTO files (original_name, custom_name, url_path, size, storage_type, storage_path, user_id, enc_key) VALUES ('a', '', 'KLOST', 1, 'local', 'KLOST', 1, $1)", lost)

	SetDataKey(newKey, oldKey)
	if got, err := GetUserByUsername(ctx, database, "u"); err != nil || got.TOTPSecret != "SECRET" {
		t.Errorf("before the change is finished: %v", err)
	}
	res, err := RewrapSecrets(ctx, database)
	if err != nil || res != (RewrapResult{TOTPSecrets: 1, FileKeys: files, Unreadable: 1}) {
		t.Fatalf("%+v, %v", res, err)
	}
	if res, err := RewrapSecrets(ctx, database); err != nil || res != (RewrapResult{Unreadable: 1}) {
		t.Errorf("second run: %+v, %v", res, err)
	}

	SetDataKey(newKey)
	for i := range files {
		f, err := GetFileByURL(ctx, database, fmt.Sprintf("K%d", i))
		if err != nil {
			t.Fatal(err)
		}
		if key, err := UnwrapFileKey(f.EncKey, f.StoragePath); err != nil || string(key) != keys[i] {
			t.Fatalf("file %d: %v", i, err)
		}
	}
	for name, want := range map[string]string{"u": "SECRET", "legacy": "PLAIN", "none": ""} {
		if u, err := GetUserByUsername(ctx, database, name); err != nil || u.TOTPSecret != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	var still string
	database.QueryRow("SELECT enc_key FROM files WHERE url_path = 'KLOST'").Scan(&still)
	if still != lost {
		t.Error("an unreadable key was overwritten")
	}
	// A file key that nobody can open must not be recorded as if all were well.
	if err := InsertFile(ctx, database, &File{URLPath: "new", StoragePath: "KLOST", UserID: 1, EncKey: lost}); err == nil {
		t.Error("stored a file with an unreadable key")
	}
}
