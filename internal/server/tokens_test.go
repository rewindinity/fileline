package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"fileline/internal/db"
)

func (lt *linkTest) createToken(t *testing.T, scopes ...string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"name": "test", "scopes": scopes, "expires_days": 1, "current_password": "Password123!"})
	resp := lt.do("POST", "/settings/tokens/create", "application/json", bytes.NewReader(body))
	var out struct{ Token string }
	json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusCreated || !strings.HasPrefix(out.Token, apiTokenPrefix) {
		t.Fatalf("create token: %d", resp.StatusCode)
	}
	return out.Token
}

// api sends a request with nothing but a token.
func (lt *linkTest) api(t *testing.T, token, method, path, contentType string, body io.Reader) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, lt.ts.URL+path, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestAPITokenScopes(t *testing.T) {
	lt := newLinkTest(t)
	f := lt.upload(t, "private.txt", map[string]string{"url_path": "priv", "is_private": "on"})
	file := "/api/files/" + strconv.Itoa(f.ID)
	tokens := map[string]string{}
	for _, scope := range apiTokenScopes {
		tokens[scope] = lt.createToken(t, scope)
	}
	for _, tc := range []struct {
		method, path, body string
		scope              string
		ok                 int
	}{
		{"GET", "/api/files", "", scopeRead, 200},
		{"GET", file, "", scopeRead, 200},
		{"GET", "/api/files/stats?id=" + strconv.Itoa(f.ID), "", scopeRead, 200},
		{"POST", "/api/files", "", scopeUpload, 400}, // allowed, but there is no file
		{"POST", "/api/upload/init", "{}", scopeUpload, 400},
		{"POST", "/api/upload/complete", "{}", scopeUpload, 404},
		{"PATCH", file, "{}", scopeManage, 200},
		{"DELETE", "/api/files/999999", "", scopeManage, 404},
	} {
		for scope, token := range tokens {
			want := http.StatusForbidden
			if scope == tc.scope {
				want = tc.ok
			}
			if code, b := lt.api(t, token, tc.method, tc.path, "application/json", strings.NewReader(tc.body)); code != want {
				t.Errorf("%s %s with %q: %d, want %d (%s)", tc.method, tc.path, scope, code, want, b)
			}
		}
		if strings.HasPrefix(tc.path, "/api/files") && !strings.Contains(tc.path, "stats") {
			for _, bad := range []string{"", "flt_WRONG", tokens[scopeRead] + "x"} {
				if code, _ := lt.api(t, bad, tc.method, tc.path, "", nil); code != http.StatusUnauthorized {
					t.Errorf("%s %s with token %q: %d", tc.method, tc.path, bad, code)
				}
			}
		}
	}

	// A private file needs "read"; the others learn nothing about it.
	for scope, token := range tokens {
		code, b := lt.api(t, token, "GET", "/f/priv?raw=1", "", nil)
		if got := code == http.StatusOK && string(b) == linkTestContent; got != (scope == scopeRead) || (!got && code != http.StatusNotFound) {
			t.Errorf("download with %q: %d", scope, code)
		}
	}

	// Nothing else accepts a token, not even one with every scope.
	all := lt.createToken(t, apiTokenScopes...)
	for _, path := range []string{"/", "/files", "/edit?id=1", "/settings", "/settings/account", "/settings/storage", "/settings/subusers", "/api/admin/storage/scan"} {
		if code, _ := lt.api(t, all, "GET", path, "", nil); code != http.StatusFound {
			t.Errorf("GET %s with a token: %d", path, code)
		}
	}
	for _, path := range []string{"/delete", "/upload", "/settings/password", "/settings/tokens/create", "/settings/tokens/delete", "/settings/data_key", "/settings/users/add", "/settings/action/storage", "/webauthn/register/begin", "/settings/recovery/generate"} {
		if code, _ := lt.api(t, all, "POST", path, "application/x-www-form-urlencoded", strings.NewReader("id="+strconv.Itoa(f.ID))); code != http.StatusFound {
			t.Errorf("POST %s with a token: %d", path, code)
		}
	}
	lt.reload(t, f)
}

func TestAPITokenOnlyReachesOwnFiles(t *testing.T) {
	lt := newLinkTest(t)
	ctx := context.Background()
	if err := db.CreateSubuser(ctx, lt.srv.db, "other", "x", 0); err != nil {
		t.Fatal(err)
	}
	other, err := db.GetUserByUsername(ctx, lt.srv.db, "other")
	if err != nil {
		t.Fatal(err)
	}
	f := lt.upload(t, "theirs.txt", map[string]string{"url_path": "theirs", "is_private": "on"})
	setLink(t, lt, f, "UPDATE files SET user_id = $1", other.ID)
	path := "/api/files/" + strconv.Itoa(f.ID)

	token := lt.createToken(t, apiTokenScopes...) // the admin's
	for _, tc := range [][2]string{{"GET", path}, {"PATCH", path}, {"DELETE", path}, {"GET", "/f/theirs?raw=1"}} {
		if code, b := lt.api(t, token, tc[0], tc[1], "application/json", strings.NewReader("{}")); code != http.StatusNotFound {
			t.Errorf("%s %s: %d %s", tc[0], tc[1], code, b)
		}
	}
	if code, _ := lt.api(t, token, "GET", "/api/files/stats?id="+strconv.Itoa(f.ID), "", nil); code != http.StatusForbidden {
		t.Errorf("stats of another user: %d", code)
	}
	if _, b := lt.api(t, token, "GET", "/api/files", "", nil); bytes.Contains(b, []byte("theirs")) {
		t.Errorf("list shows files of others: %s", b)
	}
	if code := lt.do("GET", "/f/theirs?raw=1", "", nil).StatusCode; code != http.StatusOK {
		t.Errorf("the admin's session lost access: %d", code)
	}

	// Tokens go with their owner.
	tok := &db.APIToken{UserID: other.ID, Name: "x", Scopes: scopeRead, CreatedAt: 1}
	if err := db.CreateAPIToken(ctx, lt.srv.db, tok, hashAPIToken("flt_OTHER"), 5); err != nil {
		t.Fatal(err)
	}
	if code, _ := lt.api(t, "flt_OTHER", "GET", path, "", nil); code != http.StatusOK {
		t.Errorf("owner's token: %d", code)
	}
	if err := db.DeleteUser(ctx, lt.srv.db, "other"); err != nil {
		t.Fatal(err)
	}
	if code, _ := lt.api(t, "flt_OTHER", "GET", "/api/files", "", nil); code != http.StatusUnauthorized {
		t.Errorf("token of a deleted user: %d", code)
	}
}

func TestAPITokenLifecycle(t *testing.T) {
	lt := newLinkTest(t)
	ctx := context.Background()
	create := func(body string) int {
		return lt.do("POST", "/settings/tokens/create", "application/json", strings.NewReader(body)).StatusCode
	}
	const pw = `,"current_password":"Password123!"}`
	for body, want := range map[string]int{
		`{"name":"a","scopes":["read"]}`:                                   403,
		`{"name":"a","scopes":["read"],"current_password":"wrong"}`:        403,
		`{"name":"","scopes":["read"]` + pw:                                400,
		`{"name":"` + strings.Repeat("x", 65) + `","scopes":["read"]` + pw: 400,
		`{"name":"a","scopes":[]` + pw:                                     400,
		`{"name":"a","scopes":["admin"]` + pw:                              400,
		`{"name":"a","scopes":["read","admin"]` + pw:                       400,
		`{"name":"a","scopes":["read,manage"]` + pw:                        400,
		`{"name":"a","scopes":["read"],"expires_days":-1` + pw:             400,
		`{"name":"a","scopes":["read"],"expires_days":99999999999` + pw:    400,
		`{"name":"<b>ok</b>","scopes":["manage","read","read"],"x":1` + pw: 201,
	} {
		if got := create(body); got != want {
			t.Errorf("%s: %d, want %d", body, got, want)
		}
	}
	token := lt.createToken(t, scopeRead)
	list, err := db.ListAPITokens(ctx, lt.srv.db, 1)
	if err != nil || len(list) != 2 {
		t.Fatalf("%d tokens, %v", len(list), err)
	}
	if list[1].Scopes != "read,manage" {
		t.Errorf("scopes %q", list[1].Scopes)
	}
	var stored int
	lt.srv.db.QueryRow("SELECT COUNT(*) FROM api_tokens WHERE token_hash LIKE '%' || $1 || '%'", token).Scan(&stored)
	if stored != 0 {
		t.Error("the token is stored in plain text")
	}
	if list[0].LastUsedAt != 0 {
		t.Error("used before the first use")
	}
	if code, _ := lt.api(t, token, "GET", "/api/files", "", nil); code != 200 {
		t.Fatalf("new token: %d", code)
	}
	page, _ := io.ReadAll(lt.do("GET", "/settings/account", "", nil).Body)
	if bytes.Contains(page, []byte(token)) || bytes.Contains(page, []byte("<b>ok</b>")) || !bytes.Contains(page, []byte("/settings/tokens/delete")) {
		t.Error("account page: token shown, name not escaped, or no way to revoke")
	}
	list, _ = db.ListAPITokens(ctx, lt.srv.db, 1)
	if time.Now().Unix()-list[0].LastUsedAt > 5 {
		t.Errorf("last use not recorded: %+v", list[0])
	}

	lt.srv.db.Exec("UPDATE api_tokens SET expires_at = $1 WHERE id = $2", time.Now().Unix()-1, list[0].ID)
	if code, _ := lt.api(t, token, "GET", "/api/files", "", nil); code != http.StatusUnauthorized {
		t.Errorf("expired token: %d", code)
	}
	lt.srv.db.Exec("UPDATE api_tokens SET expires_at = 0")
	lt.do("POST", "/settings/tokens/delete", "application/x-www-form-urlencoded", strings.NewReader("id="+strconv.Itoa(list[0].ID)))
	if code, _ := lt.api(t, token, "GET", "/api/files", "", nil); code != http.StatusUnauthorized {
		t.Errorf("revoked token: %d", code)
	}
	if ok, _ := db.DeleteAPIToken(ctx, lt.srv.db, list[1].ID, 999); ok {
		t.Error("deleted somebody else's token")
	}
	for i := range 3 {
		err = db.CreateAPIToken(ctx, lt.srv.db, &db.APIToken{UserID: 1, Name: "n", Scopes: "read"}, fmt.Sprint(i), 2)
	}
	if err != db.ErrTooManyTokens {
		t.Errorf("limit: %v", err)
	}
}

// Reverse proxies with their own login send credentials of theirs along.
func TestForeignAuthorizationHeadersAreIgnored(t *testing.T) {
	lt := newLinkTest(t)
	for _, h := range []string{"Basic dXNlcjpwYXNz", "Bearer eyJhbGciOi.x.y"} {
		if code := lt.do("GET", "/api/files", "", nil, "Authorization", h).StatusCode; code != http.StatusOK {
			t.Errorf("%s: %d", h, code)
		}
	}
}

func TestAPIFiles(t *testing.T) {
	useChunkDir(t)
	lt := newLinkTest(t)
	token := lt.createToken(t, apiTokenScopes...)
	big := bytes.Repeat([]byte("0123456789"), 300_000) // above the default body limit of 1 MB
	ct, body := uploadForm(t, "big.bin", big, map[string]string{"url_path": "big", "custom_name": "Big", "max_downloads": "3", "is_private": "on"})
	code, b := lt.api(t, token, "POST", "/api/files", ct, body)
	var f apiFile
	if err := json.Unmarshal(b, &f); err != nil || code != http.StatusCreated {
		t.Fatalf("upload: %d %s", code, b)
	}
	if f.ID == 0 || f.Name != "Big" || f.Size != int64(len(big)) || f.MaxDownloads != 3 || !f.IsPrivate || !strings.HasSuffix(f.URL, "/f/big") || f.UploadedAt.IsZero() || f.ExpiresAt != nil {
		t.Errorf("uploaded: %+v", f)
	}
	if _, got := lt.api(t, token, "GET", "/f/big?raw=1", "", nil); !bytes.Equal(got, big) {
		t.Errorf("downloaded %d bytes", len(got))
	}

	edit := func(id int, body string) (int, apiFile) {
		code, b := lt.api(t, token, "PATCH", "/api/files/"+strconv.Itoa(id), "application/json", strings.NewReader(body))
		var f apiFile
		json.Unmarshal(b, &f)
		return code, f
	}
	// Only what is sent changes.
	code, got := edit(f.ID, `{"expires_in":3600,"link_password":"`+linkTestPassword+`"}`)
	if code != 200 || got.ExpiresAt == nil || !got.HasPassword || got.Name != "Big" || got.MaxDownloads != 3 || !got.IsPrivate || got.URLPath != "big" {
		t.Errorf("edit: %d %+v", code, got)
	}
	code, got = edit(f.ID, `{"is_private":false,"remove_link_password":true,"expires_in":0,"custom_name":"","random_url":true}`)
	if code != 200 || got.IsPrivate || got.HasPassword || got.ExpiresAt != nil || got.Name != "big.bin" || len(got.URLPath) != 20 {
		t.Errorf("second edit: %d %+v", code, got)
	}
	lt.upload(t, "x.txt", map[string]string{"url_path": "taken"})
	for body, want := range map[string]int{
		`{"is_privat":true}`:        400,
		`{"url_path":"a/b"}`:        400,
		`{"url_path":"taken"}`:      409,
		`{"expires_in":5}`:          400,
		`{"link_password":"short"}`: 400,
		`not json`:                  400,
		`{"custom_name":"` + strings.Repeat("y", maxCustomNameLen+1) + `"}`: 400,
	} {
		if code, _ := edit(f.ID, body); code != want {
			t.Errorf("PATCH %.40s: %d, want %d", body, code, want)
		}
	}

	// Pages follow each other without gaps.
	seen := map[int]bool{}
	for cursor, pages := "", 0; pages < 5; pages++ {
		_, b := lt.api(t, token, "GET", "/api/files?limit=1&cursor="+cursor, "", nil)
		var page struct {
			Files      []apiFile `json:"files"`
			NextCursor string    `json:"next_cursor"`
		}
		if err := json.Unmarshal(b, &page); err != nil {
			t.Fatal(err)
		}
		for _, f := range page.Files {
			seen[f.ID] = true
		}
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	if len(seen) != 2 {
		t.Errorf("paging returned %d files", len(seen))
	}
	for _, q := range []string{"limit=0", "limit=9999", "limit=x", "cursor=%21%21"} {
		if code, _ := lt.api(t, token, "GET", "/api/files?"+q, "", nil); code != 400 {
			t.Errorf("?%s: %d", q, code)
		}
	}

	// Chunked upload with a token.
	_, b = lt.api(t, token, "POST", "/api/upload/init", "application/json", strings.NewReader(fmt.Sprintf(`{"file_name":"c.txt","total_size":%d,"total_chunks":1}`, len(linkTestContent))))
	var started struct {
		ID string `json:"upload_id"`
	}
	json.Unmarshal(b, &started)
	ct, body = chunkForm(t, []byte(linkTestContent))
	if code, b := lt.api(t, token, "POST", "/api/upload/chunk?chunk_index=0&upload_id="+started.ID, ct, body); code != 200 {
		t.Fatalf("chunk: %d %s", code, b)
	}
	_, b = lt.api(t, token, "POST", "/api/upload/complete", "application/json", strings.NewReader(`{"upload_id":"`+started.ID+`"}`))
	var done struct {
		Success bool
		File    apiFile
	}
	if json.Unmarshal(b, &done); !done.Success || done.File.ID == 0 {
		t.Errorf("complete: %s", b)
	}

	path := "/api/files/" + strconv.Itoa(f.ID)
	if code, _ := lt.api(t, token, "DELETE", path, "", nil); code != http.StatusNoContent {
		t.Errorf("delete: %d", code)
	}
	if code, _ := lt.api(t, token, "GET", path, "", nil); code != http.StatusNotFound {
		t.Errorf("after delete: %d", code)
	}
	if code, _ := lt.api(t, token, "PUT", path, "", nil); code != http.StatusMethodNotAllowed {
		t.Errorf("PUT: %d", code)
	}
}
