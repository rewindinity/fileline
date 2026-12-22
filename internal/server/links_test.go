package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fileline/internal/db"
)

const (
	linkTestContent  = "SECRET-CONTENT-0123456789"
	linkTestPassword = "correct horse battery"
)

type linkTest struct {
	srv *Server
	ts  *httptest.Server
	do  func(method, path, contentType string, body io.Reader, headers ...string) *http.Response
}

func newLinkTest(t *testing.T) *linkTest {
	srv, _, _, _ := setupTestServer(t)
	ts, do := sessionClient(t, srv)
	return &linkTest{srv, ts, do}
}

func (lt *linkTest) upload(t *testing.T, name string, fields map[string]string) *db.File {
	t.Helper()
	ct, body := uploadForm(t, name, []byte(linkTestContent), fields)
	if resp := lt.do("POST", "/upload", ct, body); resp.StatusCode != http.StatusFound {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("upload: %d %s", resp.StatusCode, b)
	}
	files, err := db.GetFilesPage(context.Background(), lt.srv.db, db.FilePageOpts{Limit: 1})
	if err != nil || len(files.Files) == 0 {
		t.Fatalf("no file after upload: %v", err)
	}
	return files.Files[0]
}

func (lt *linkTest) reload(t *testing.T, f *db.File) *db.File {
	t.Helper()
	got, err := db.GetFileByID(context.Background(), lt.srv.db, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (lt *linkTest) edit(t *testing.T, f *db.File, fields url.Values) *http.Response {
	t.Helper()
	fields.Set("id", strconv.Itoa(f.ID))
	if !fields.Has("url_path") {
		fields.Set("url_path", f.URLPath)
	}
	return lt.do("POST", "/edit", "application/x-www-form-urlencoded", strings.NewReader(fields.Encode()))
}

func newVisitor() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func (lt *linkTest) get(t *testing.T, c *http.Client, path string, headers ...string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest("GET", lt.ts.URL+path, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func (lt *linkTest) unlock(t *testing.T, c *http.Client, path, password string) (int, string) {
	t.Helper()
	resp, err := c.PostForm(lt.ts.URL+path, url.Values{"password": {password}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestLinkPassword(t *testing.T) {
	lt := newLinkTest(t)
	f := lt.upload(t, "hidden-name.txt", map[string]string{"url_path": "pw", "link_password": linkTestPassword, "stats_enabled": "on"})
	if f.LinkPasswordHash == "" || strings.Contains(f.LinkPasswordHash, linkTestPassword) {
		t.Fatalf("stored password: %q", f.LinkPasswordHash)
	}

	// No way around the password page, and it does not reveal the file.
	for _, path := range []string{"/f/pw", "/f/pw?raw=1", "/f/pw?download=1", "/f/pw?raw=1&download=1"} {
		for _, headers := range [][]string{nil, {"Range", "bytes=5-9"}, {"If-None-Match", "*"}, {"User-Agent", "Discordbot/2.0"}, {"Cookie", accessCookieName + "=99999999999.00"}} {
			code, body, h := lt.get(t, newVisitor(), path, headers...)
			if code != http.StatusUnauthorized || strings.Contains(body, linkTestContent) || strings.Contains(body, "hidden-name") {
				t.Errorf("%s %v: %d %q", path, headers, code, body)
			}
			if !strings.Contains(h.Get("Cache-Control"), "no-store") {
				t.Errorf("%s: Cache-Control %q", path, h.Get("Cache-Control"))
			}
		}
	}
	if code, _, _ := lt.get(t, newVisitor(), "/oembed?f=pw"); code != http.StatusNotFound {
		t.Errorf("oembed: %d", code)
	}

	c := newVisitor()
	if code, body := lt.unlock(t, c, "/f/pw?raw=1", "wrong password"); code != http.StatusUnauthorized || !strings.Contains(body, "Incorrect password") {
		t.Errorf("wrong password: %d", code)
	}
	if code, body := lt.unlock(t, c, "/f/pw?raw=1", linkTestPassword); code != http.StatusOK || body != linkTestContent {
		t.Fatalf("right password: %d %q", code, body)
	}
	code, body, h := lt.get(t, c, "/f/pw?raw=1", "Range", "bytes=0-5")
	if code != http.StatusPartialContent || body != "SECRET" || !strings.Contains(h.Get("Cache-Control"), "no-store") {
		t.Errorf("range after unlocking: %d %q %q", code, body, h.Get("Cache-Control"))
	}

	// The cookie is only good for this file and this password.
	lt.upload(t, "other.txt", map[string]string{"url_path": "pw2", "link_password": linkTestPassword})
	u, _ := url.Parse(lt.ts.URL + "/f/pw")
	cookie := c.Jar.Cookies(u)[0]
	if code, _, _ := lt.get(t, newVisitor(), "/f/pw2?raw=1", "Cookie", cookie.String()); code != http.StatusUnauthorized {
		t.Errorf("cookie of another file: %d", code)
	}
	if resp := lt.edit(t, f, url.Values{"link_password": {"another good password"}}); resp.StatusCode != http.StatusFound {
		t.Fatalf("edit: %d", resp.StatusCode)
	}
	if code, _, _ := lt.get(t, c, "/f/pw?raw=1"); code != http.StatusUnauthorized {
		t.Errorf("old cookie after a password change: %d", code)
	}

	// The owner needs no password; saving other settings keeps it; removing it opens the link.
	if resp := lt.do("GET", "/f/pw?raw=1", "", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("owner: %d", resp.StatusCode)
	}
	hash := lt.reload(t, f).LinkPasswordHash
	page := lt.do("GET", fmt.Sprintf("/edit?id=%d", f.ID), "", nil)
	if b, _ := io.ReadAll(page.Body); bytes.Contains(b, []byte(hash)) || !bytes.Contains(b, []byte("remove_link_password")) {
		t.Error("edit page leaks the hash or cannot remove the password")
	}
	lt.edit(t, f, url.Values{"custom_name": {"x"}})
	if lt.reload(t, f).LinkPasswordHash != hash {
		t.Error("saving other settings changed the password")
	}
	lt.edit(t, f, url.Values{"remove_link_password": {"on"}})
	if code, body, _ := lt.get(t, newVisitor(), "/f/pw?raw=1"); code != http.StatusOK || body != linkTestContent {
		t.Errorf("after removing the password: %d", code)
	}
}

func TestLinkPasswordAttemptsAreLimited(t *testing.T) {
	lt := newLinkTest(t)
	lt.upload(t, "a.txt", map[string]string{"url_path": "a", "link_password": linkTestPassword})
	lt.upload(t, "b.txt", map[string]string{"url_path": "b", "link_password": linkTestPassword})
	c := newVisitor()
	code := 0
	for i := 0; i < linkMaxAttempts; i++ {
		code, _ = lt.unlock(t, c, "/f/a", "wrong password")
	}
	if code != http.StatusTooManyRequests {
		t.Errorf("last attempt: %d", code)
	}
	if code, body := lt.unlock(t, c, "/f/a?raw=1", linkTestPassword); code != http.StatusTooManyRequests || strings.Contains(body, linkTestContent) {
		t.Errorf("right password while locked: %d", code)
	}
	if code, _ := lt.unlock(t, c, "/f/b?raw=1", linkTestPassword); code != http.StatusOK {
		t.Errorf("another file is locked too: %d", code)
	}
}

func TestDownloadLimit(t *testing.T) {
	lt := newLinkTest(t)
	f := lt.upload(t, "limited.txt", map[string]string{"url_path": "lim", "max_downloads": "2"})

	// Looking at the page, as bots do, uses nothing.
	for range 5 {
		if code, body, _ := lt.get(t, newVisitor(), "/f/lim?raw=1", "User-Agent", "Discordbot/2.0"); code != http.StatusUnauthorized || strings.Contains(body, linkTestContent) {
			t.Fatalf("before confirming: %d", code)
		}
	}
	lt.do("GET", "/f/lim?raw=1", "", nil) // nor does the owner
	if n := lt.reload(t, f).DownloadCount; n != 0 {
		t.Fatalf("count %d before the first download", n)
	}

	// More visitors at once than downloads: exactly two get the file.
	var wg sync.WaitGroup
	var got atomic.Int32
	winners := make(chan *http.Client, 20)
	for range 20 {
		wg.Go(func() {
			c := newVisitor()
			resp, err := c.PostForm(lt.ts.URL+"/f/lim?raw=1", nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			if b, _ := io.ReadAll(resp.Body); string(b) == linkTestContent {
				got.Add(1)
				winners <- c
			} else if resp.StatusCode != http.StatusNotFound {
				t.Errorf("loser got %d", resp.StatusCode)
			}
		})
	}
	wg.Wait()
	if got.Load() != 2 || lt.reload(t, f).DownloadCount != 2 {
		t.Fatalf("%d downloads, count %d, want 2", got.Load(), lt.reload(t, f).DownloadCount)
	}

	// Whoever paid can seek and resume without being counted again.
	c := <-winners
	for range 3 {
		if code, body, _ := lt.get(t, c, "/f/lim?raw=1", "Range", "bytes=0-5"); code != http.StatusPartialContent || body != "SECRET" {
			t.Errorf("resume: %d", code)
		}
	}
	if n := lt.reload(t, f).DownloadCount; n != 2 {
		t.Errorf("count %d after resuming", n)
	}
	if code, _, _ := lt.get(t, newVisitor(), "/f/lim"); code != http.StatusNotFound {
		t.Errorf("used-up link: %d", code)
	}
	lt.edit(t, f, url.Values{"reset_downloads": {"on"}})
	if code, _, _ := lt.get(t, newVisitor(), "/f/lim"); code != http.StatusUnauthorized {
		t.Errorf("after resetting the counter: %d", code)
	}
}

func setLink(t *testing.T, lt *linkTest, f *db.File, query string, args ...any) {
	t.Helper()
	if _, err := lt.srv.db.Exec(query+fmt.Sprintf(" WHERE id = %d", f.ID), args...); err != nil {
		t.Fatal(err)
	}
}

func TestLinkExpiry(t *testing.T) {
	lt := newLinkTest(t)
	f := lt.upload(t, "exp.txt", map[string]string{"url_path": "exp", "expires_in": "600"})
	if left := f.ExpiresAt - time.Now().Unix(); left < 590 || left > 600 {
		t.Fatalf("expires in %d s", left)
	}
	_, _, h := lt.get(t, newVisitor(), "/f/exp?raw=1")
	m := regexp.MustCompile(`max-age=(\d+)`).FindStringSubmatch(h.Get("Cache-Control"))
	if m == nil {
		t.Fatalf("Cache-Control %q", h.Get("Cache-Control"))
	}
	if age, _ := strconv.Atoi(m[1]); age > 600 {
		t.Errorf("may be cached for %d s, longer than the link lives", age)
	}

	setLink(t, lt, f, "UPDATE files SET expires_at = $1", time.Now().Unix()-1)
	for _, path := range []string{"/f/exp", "/f/exp?raw=1", "/f/exp?download=1", "/oembed?f=exp"} {
		if code, body, _ := lt.get(t, newVisitor(), path, "If-None-Match", "*"); code != http.StatusNotFound || strings.Contains(body, linkTestContent) {
			t.Errorf("%s after expiry: %d", path, code)
		}
	}
	if resp := lt.do("GET", "/f/exp?raw=1", "", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("owner after expiry: %d", resp.StatusCode)
	}
	if b, _ := io.ReadAll(lt.do("GET", "/files", "", nil).Body); !bytes.Contains(b, []byte("badge-ended")) {
		t.Error("the file list does not show that the link expired")
	}

	// Without the option the file stays.
	lt.srv.deleteExpiredFiles(context.Background(), time.Now())
	lt.reload(t, f)
	lt.edit(t, f, url.Values{"expires_in": {"0"}})
	if code, _, _ := lt.get(t, newVisitor(), "/f/exp?raw=1"); code != http.StatusOK {
		t.Errorf("after removing the expiry: %d", code)
	}
}

func TestExpiredFilesAreDeleted(t *testing.T) {
	lt := newLinkTest(t)
	ctx := context.Background()
	now := time.Now()
	del := map[string]string{"delete_on_expiry": "on"}
	expired := lt.upload(t, "1.txt", del)
	alive := lt.upload(t, "2.txt", del)
	usedUp := lt.upload(t, "3.txt", del)
	inUse := lt.upload(t, "4.txt", del)
	setLink(t, lt, expired, "UPDATE files SET expires_at = $1", now.Unix()-1)
	setLink(t, lt, alive, "UPDATE files SET expires_at = $1", now.Unix()+60)
	setLink(t, lt, usedUp, "UPDATE files SET max_downloads = 1, download_count = 1, last_download_at = $1", now.Add(-accessTTL-time.Minute).Unix())
	setLink(t, lt, inUse, "UPDATE files SET max_downloads = 1, download_count = 1, last_download_at = $1", now.Add(-time.Minute).Unix())

	lt.srv.deleteExpiredFiles(ctx, now)
	for _, tc := range []struct {
		f    *db.File
		gone bool
	}{{expired, true}, {alive, false}, {usedUp, true}, {inUse, false}} {
		_, err := db.GetFileByID(ctx, lt.srv.db, tc.f.ID)
		rc, stErr := lt.srv.storage.Get(ctx, tc.f.StoragePath)
		if stErr == nil {
			rc.Close()
		}
		if (err != nil) != tc.gone || (stErr != nil) != tc.gone {
			t.Errorf("%s: gone=%t, want %t (record: %v, object: %v)", tc.f.OriginalName, err != nil, tc.gone, err, stErr)
		}
	}
}

func TestRandomLinks(t *testing.T) {
	lt := newLinkTest(t)
	random := regexp.MustCompile(`^[a-z2-7]{20}$`)
	if f := lt.upload(t, "holiday.jpg", nil); f.URLPath != "holiday.jpg" {
		t.Errorf("default link changed: %q", f.URLPath)
	}
	if f := lt.upload(t, "holiday.jpg", map[string]string{"random_url": "on"}); !random.MatchString(f.URLPath) {
		t.Errorf("random link: %q", f.URLPath)
	}
	if f := lt.upload(t, "holiday.jpg", map[string]string{"random_url": "on", "url_path": "mine"}); f.URLPath != "mine" {
		t.Errorf("chosen link: %q", f.URLPath)
	}
	lt.srv.cfg.RandomLinks = true
	if f := lt.upload(t, "plan.txt", nil); !random.MatchString(f.URLPath) {
		t.Errorf("random by default: %q", f.URLPath)
	}
	if f := lt.upload(t, "plan.txt", map[string]string{"random_url": "off"}); f.URLPath != "plan.txt" {
		t.Errorf("switched off for one file: %q", f.URLPath)
	}
}

func TestLinkOptionsWithChunkedUpload(t *testing.T) {
	useChunkDir(t)
	lt := newLinkTest(t)
	start := func(extra string) *http.Response {
		return lt.do("POST", "/api/upload/init", "application/json", strings.NewReader(fmt.Sprintf(`{"file_name":"c.txt","total_size":%d,"total_chunks":1,%s}`, len(linkTestContent), extra)))
	}
	for _, bad := range []string{`"expires_in":-5`, `"expires_in":5`, `"max_downloads":-1`, `"link_password":"short"`} {
		if resp := start(bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, resp.StatusCode)
		}
	}
	resp := start(`"expires_in":3600,"max_downloads":3,"link_password":"` + linkTestPassword + `","delete_on_expiry":true,"random_url":true`)
	var out struct {
		ID string `json:"upload_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	ct, body := chunkForm(t, []byte(linkTestContent))
	if resp := lt.do("POST", "/api/upload/chunk?upload_id="+out.ID+"&chunk_index=0", ct, body); resp.StatusCode != http.StatusOK {
		t.Fatalf("chunk: %d", resp.StatusCode)
	}
	if resp := lt.do("POST", "/api/upload/complete", "application/json", strings.NewReader(`{"upload_id":"`+out.ID+`"}`)); resp.StatusCode != http.StatusOK {
		t.Fatalf("complete: %d", resp.StatusCode)
	}
	page, err := db.GetFilesPage(context.Background(), lt.srv.db, db.FilePageOpts{Limit: 1})
	if err != nil || len(page.Files) != 1 {
		t.Fatal(err)
	}
	f := page.Files[0]
	if len(f.URLPath) != 20 || f.MaxDownloads != 3 || !f.DeleteOnExpiry || f.ExpiresAt == 0 {
		t.Errorf("stored: %+v", f)
	}
	if code, body := lt.unlock(t, newVisitor(), "/f/"+f.URLPath+"?raw=1", linkTestPassword); code != http.StatusOK || body != linkTestContent {
		t.Errorf("unlock: %d", code)
	}
}

func TestInvalidLinkOptionsAreRejected(t *testing.T) {
	lt := newLinkTest(t)
	f := lt.upload(t, "a.txt", nil)
	for _, bad := range []url.Values{
		{"expires_in": {"custom"}}, {"expires_in": {"-60"}}, {"expires_in": {"99999999999"}},
		{"max_downloads": {"-1"}}, {"max_downloads": {"x"}}, {"link_password": {"short"}},
	} {
		if resp := lt.edit(t, f, bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, resp.StatusCode)
		}
	}
}

// Settings sent by scripts written for older versions must not reset the new ones.
func TestEditWithoutLinkFieldsKeepsThem(t *testing.T) {
	lt := newLinkTest(t)
	f := lt.upload(t, "a.txt", map[string]string{"expires_in": "3600", "max_downloads": "5", "delete_on_expiry": "on", "link_password": linkTestPassword})
	lt.edit(t, f, url.Values{"custom_name": {"new"}})
	got := lt.reload(t, f)
	if got.CustomName != "new" || got.ExpiresAt != f.ExpiresAt || got.MaxDownloads != 5 || !got.DeleteOnExpiry || got.LinkPasswordHash != f.LinkPasswordHash {
		t.Errorf("after edit: %+v", got)
	}
	lt.edit(t, f, url.Values{"link_options_present": {"1"}})
	if lt.reload(t, f).DeleteOnExpiry {
		t.Error("unchecking the box had no effect")
	}
}

func chunkForm(t *testing.T, content []byte) (string, io.Reader) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("chunk", "chunk")
	fw.Write(content)
	mw.Close()
	return mw.FormDataContentType(), &body
}

func TestRandomLinksSetting(t *testing.T) {
	lt := newLinkTest(t)
	lt.srv.SetConfigPath(filepath.Join(t.TempDir(), "config.json"))
	for _, tc := range []struct {
		form string
		want bool
	}{{"link_settings_present=1&random_links=on", true}, {"max_upload_size_mb=100", true}, {"link_settings_present=1", false}} {
		if resp := lt.do("POST", "/settings/action/storage", "application/x-www-form-urlencoded", strings.NewReader(tc.form)); resp.StatusCode != http.StatusFound || strings.Contains(resp.Header.Get("Location"), "error") {
			t.Fatalf("%s: %d %s", tc.form, resp.StatusCode, resp.Header.Get("Location"))
		}
		if lt.srv.cfg.RandomLinks != tc.want {
			t.Errorf("%s: random_links=%t", tc.form, lt.srv.cfg.RandomLinks)
		}
	}
}
