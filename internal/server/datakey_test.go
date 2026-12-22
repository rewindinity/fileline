package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"fileline/internal/config"
	"fileline/internal/db"
)

func newDataKeyTest(t *testing.T) (*linkTest, string) {
	t.Setenv("FL_DATA_KEY", "")
	useChunkDir(t)
	lt := newLinkTest(t)
	db.SetDataKey(testDataKey)
	t.Cleanup(func() { db.SetDataKey("") })
	lt.srv.cfg.DataKey = testDataKey
	lt.srv.cfg.EncryptFiles = true
	path := filepath.Join(t.TempDir(), "config.json")
	lt.srv.SetConfigPath(path)
	return lt, path
}

func (lt *linkTest) changeDataKey(password string) string {
	resp := lt.do("POST", "/settings/data_key", "application/x-www-form-urlencoded", strings.NewReader("current_password="+url.QueryEscape(password)))
	loc, _ := url.QueryUnescape(resp.Header.Get("Location"))
	return loc
}

func TestChangeDataKey(t *testing.T) {
	lt, configPath := newDataKeyTest(t)
	ctx := context.Background()
	const totpSecret = "JBSWY3DPEHPK3PXP"
	if err := db.UpdateUserAuthData(ctx, lt.srv.db, "admin", totpSecret, "[]"); err != nil {
		t.Fatal(err)
	}
	lt.ts, lt.do = sessionClient(t, lt.srv) // the change above ended the session
	lt.upload(t, "before.txt", map[string]string{"url_path": "before"})

	// An upload that starts before the change and ends after it.
	initBody := fmt.Sprintf(`{"file_name":"d.txt","url_path":"during","total_size":%d,"total_chunks":1}`, len(linkTestContent))
	var started struct {
		ID string `json:"upload_id"`
	}
	json.NewDecoder(lt.do("POST", "/api/upload/init", "application/json", strings.NewReader(initBody)).Body).Decode(&started)

	if loc := lt.changeDataKey("wrong password"); !strings.Contains(loc, "error=Incorrect") || lt.srv.cfg.DataKey != testDataKey {
		t.Fatalf("wrong password: %s", loc)
	}
	if loc := lt.changeDataKey("Password123!"); !strings.Contains(loc, "success=Data key changed") {
		t.Fatalf("change: %s", loc)
	}

	ct, body := chunkForm(t, []byte(linkTestContent))
	if resp := lt.do("POST", "/api/upload/chunk?chunk_index=0&upload_id="+started.ID, ct, body); resp.StatusCode != http.StatusOK {
		t.Fatalf("chunk: %d", resp.StatusCode)
	}
	if resp := lt.do("POST", "/api/upload/complete", "application/json", strings.NewReader(`{"upload_id":"`+started.ID+`"}`)); resp.StatusCode != http.StatusOK {
		t.Fatalf("complete: %d", resp.StatusCode)
	}
	lt.upload(t, "after.txt", map[string]string{"url_path": "after"})

	var saved config.Config
	raw, _ := os.ReadFile(configPath)
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.DataKey == testDataKey || len(saved.DataKey) < 32 || bytes.Contains(raw, []byte(testDataKey)) || saved.DataKeyOld != "" {
		t.Fatalf("saved configuration: new=%t old=%q", saved.DataKey != testDataKey, saved.DataKeyOld)
	}

	// As after a restart: only the key from the file is known.
	db.SetDataKey(saved.DataKey)
	for _, name := range []string{"before", "during", "after"} {
		if b, _ := io.ReadAll(lt.do("GET", "/f/"+name+"?raw=1", "", nil).Body); string(b) != linkTestContent {
			t.Errorf("%s is unreadable: %.60q", name, b)
		}
	}
	if u, err := db.GetUserByUsername(ctx, lt.srv.db, "admin"); err != nil || u.TOTPSecret != totpSecret {
		t.Errorf("2FA secret: %v", err)
	}
	db.SetDataKey(testDataKey)
	if db.CheckFileKeys(ctx, lt.srv.db) == nil {
		t.Error("the old data key still opens files")
	}
}

// Uploads must survive any number of changes at any moment.
func TestChangeDataKeyDuringUploads(t *testing.T) {
	lt, _ := newDataKeyTest(t)
	ctx := context.Background()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var links []string
	for w := range 4 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				link := fmt.Sprintf("u%d-%d", w, i)
				ct, body := uploadForm(t, "a.txt", []byte(linkTestContent), map[string]string{"url_path": link})
				if resp := lt.do("POST", "/upload", ct, body); resp.StatusCode != http.StatusFound {
					t.Errorf("upload: %d", resp.StatusCode)
					return
				}
				mu.Lock()
				links = append(links, link)
				mu.Unlock()
			}
		})
	}
	for range 3 {
		if loc := lt.changeDataKey("Password123!"); !strings.Contains(loc, "success=") {
			t.Errorf("change: %s", loc)
		}
	}
	close(stop)
	wg.Wait()
	db.SetDataKey(lt.srv.cfg.DataKey)
	for _, link := range links {
		if b, _ := io.ReadAll(lt.do("GET", "/f/"+link+"?raw=1", "", nil).Body); string(b) != linkTestContent {
			t.Fatalf("%s of %d files is unreadable", link, len(links))
		}
	}
	if res, err := db.RewrapSecrets(ctx, lt.srv.db); err != nil || res != (db.RewrapResult{}) {
		t.Errorf("left over after the change: %+v, %v", res, err)
	}
	t.Logf("%d uploads", len(links))
}

func TestChangeDataKeyFailures(t *testing.T) {
	lt, configPath := newDataKeyTest(t)
	lt.upload(t, "a.txt", map[string]string{"url_path": "a"})
	readable := func() bool {
		b, _ := io.ReadAll(lt.do("GET", "/f/a?raw=1", "", nil).Body)
		return string(b) == linkTestContent
	}

	// The configuration cannot be saved: nothing may change.
	blocked := filepath.Join(t.TempDir(), "file")
	os.WriteFile(blocked, nil, 0o600)
	lt.srv.SetConfigPath(filepath.Join(blocked, "config.json"))
	if loc := lt.changeDataKey("Password123!"); !strings.Contains(loc, "could not be saved") {
		t.Errorf("unwritable configuration: %s", loc)
	}
	if lt.srv.cfg.DataKey != testDataKey || lt.srv.cfg.DataKeyOld != "" || !readable() {
		t.Error("the key changed although it could not be saved")
	}

	// The database fails halfway: both keys stay in the file and the next attempt finishes the job.
	lt.srv.SetConfigPath(configPath)
	if _, err := lt.srv.db.Exec("CREATE TRIGGER fail BEFORE UPDATE OF enc_key ON files BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	if loc := lt.changeDataKey("Password123!"); !strings.Contains(loc, "Restart FileLine to finish") {
		t.Errorf("database error: %s", loc)
	}
	cfg, err := config.Load(configPath, false)
	if err != nil || cfg.DataKeyOld != testDataKey || cfg.DataKey == testDataKey {
		t.Fatalf("configuration after the error: %v", err)
	}
	if !readable() {
		t.Error("unreadable between the two keys")
	}
	db.SetDataKey(cfg.DataKey, cfg.OldDataKeys()...) // restart
	if !readable() {
		t.Error("unreadable after a restart between the two keys")
	}
	if loc := lt.changeDataKey("Password123!"); !strings.Contains(loc, "error=") || lt.srv.cfg.DataKeyOld != testDataKey {
		t.Errorf("a second change dropped a key that is still in use: %s", loc)
	}
	lt.srv.db.Exec("DROP TRIGGER fail")
	if loc := lt.changeDataKey("Password123!"); !strings.Contains(loc, "success=") {
		t.Errorf("retry: %s", loc)
	}
	db.SetDataKey(lt.srv.cfg.DataKey)
	if !readable() {
		t.Error("unreadable after the retry")
	}

	// A key from the environment cannot be changed here.
	t.Setenv("FL_DATA_KEY", testDataKey)
	cfg, err = config.Load(configPath, false)
	if err != nil {
		t.Fatal(err)
	}
	lt.srv.mu.Lock()
	key := lt.srv.cfg.DataKey
	cfg.JWTKey = lt.srv.cfg.JWTKey
	lt.srv.cfg = cfg
	lt.srv.mu.Unlock()
	before, _ := os.ReadFile(configPath)
	if loc := lt.changeDataKey("Password123!"); !strings.Contains(loc, "comes from the environment") {
		t.Errorf("key from the environment: %s", loc)
	}
	if after, _ := os.ReadFile(configPath); !bytes.Equal(before, after) || !bytes.Contains(after, []byte(key)) {
		t.Error("the configuration was changed")
	}
}
