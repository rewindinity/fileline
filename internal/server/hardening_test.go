package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fileline/internal/config"
	"fileline/internal/db"
	"fileline/internal/storage"

	"github.com/pquerna/otp/totp"
)

const testDataKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// sessionClient returns a test server and a function that sends requests as the admin.
func sessionClient(t *testing.T, srv *Server) (*httptest.Server, func(method, path, contentType string, body io.Reader, headers ...string) *http.Response) {
	t.Helper()
	ts := httptest.NewServer(srv.httpServer.Handler)
	t.Cleanup(ts.Close)
	rec := httptest.NewRecorder()
	srv.setJWTCookie(rec, "admin")
	cookie := rec.Result().Cookies()[0]
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return ts, func(method, path, contentType string, body io.Reader, headers ...string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
}

func uploadForm(t *testing.T, name string, content []byte, fields map[string]string) (string, io.Reader) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("file", name)
	fw.Write(content)
	for k, v := range fields {
		mw.WriteField(k, v)
	}
	mw.Close()
	return mw.FormDataContentType(), &body
}

// useChunkDir gives the test its own chunk directory.
func useChunkDir(t *testing.T) {
	t.Helper()
	SetChunkBaseDir(t.TempDir())
	t.Cleanup(func() { SetChunkBaseDir("") })
}

func assertNoPlaintext(t *testing.T, marker string, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		filepath.Walk(dir, func(path string, fi os.FileInfo, err error) error {
			if err == nil && fi.Mode().IsRegular() {
				if b, _ := os.ReadFile(path); bytes.Contains(b, []byte(marker)) {
					t.Errorf("plaintext found in %s", path)
				}
			}
			return nil
		})
	}
}

// getProvider used to be called with s.mu held; with a writer waiting, the server stopped for good.
func TestNoDeadlockBetweenDownloadsAndLogins(t *testing.T) {
	srv, _, user, ctx := setupTestServer(t)
	if err := srv.storage.Save(ctx, "K", strings.NewReader("hi")); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertFile(ctx, srv.db, &db.File{OriginalName: "a.txt", URLPath: "a", Size: 2, StorageType: "local", StoragePath: "K", UserID: user.ID}); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	loop := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					f()
				}
			}
		}()
	}
	for range 8 {
		loop(func() {
			srv.httpServer.Handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/f/a?raw=1", nil))
		})
		loop(func() { // any writer waiting for the lock
			srv.mu.Lock()
			defer srv.mu.Unlock()
			srv.cfg.Debug = false
		})
	}
	time.Sleep(500 * time.Millisecond)
	close(stop)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("server deadlocked")
	}
}

func TestLargeUploadLeavesNoTempFiles(t *testing.T) {
	useChunkDir(t)
	for _, encrypt := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypt=%t", encrypt), func(t *testing.T) {
			srv, cfg, _, _ := setupTestServer(t)
			db.SetDataKey(testDataKey)
			cfg.EncryptFiles = encrypt
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			_, do := sessionClient(t, srv)
			ct, body := uploadForm(t, "big.bin", bytes.Repeat([]byte("TOPSECRET"), 1<<20), nil)
			if resp := do("POST", "/upload", ct, body); resp.StatusCode != http.StatusFound {
				t.Fatalf("status %d", resp.StatusCode)
			}
			for _, pattern := range []string{tmp + "/*", chunkBaseDir() + "/*"} {
				if left, _ := filepath.Glob(pattern); len(left) > 0 {
					t.Errorf("left behind: %v", left)
				}
			}
		})
	}
}

func TestEncryptedUploadAndDownload(t *testing.T) {
	useChunkDir(t)
	srv, cfg, _, ctx := setupTestServer(t)
	db.SetDataKey(testDataKey)
	t.Cleanup(func() { db.SetDataKey("") })
	_, do := sessionClient(t, srv)

	// A file from before encryption was turned on must stay readable.
	ct, body := uploadForm(t, "old.txt", []byte("old plain file"), map[string]string{"url_path": "old"})
	if resp := do("POST", "/upload", ct, body); resp.StatusCode != http.StatusFound {
		t.Fatalf("plain upload: %d", resp.StatusCode)
	}

	cfg.EncryptFiles = true
	cfg.ChunkSizeMB = 1
	content := bytes.Repeat([]byte("TOPSECRET-0123456789abcdef\n"), 100_000) // about 2.6 MB
	ct, body = uploadForm(t, "single.bin", content, map[string]string{"url_path": "single", "is_private": "on"})
	if resp := do("POST", "/upload", ct, body); resp.StatusCode != http.StatusFound {
		t.Fatalf("encrypted upload: %d", resp.StatusCode)
	}

	chunks := (len(content) + 1<<20 - 1) >> 20
	initBody, _ := json.Marshal(map[string]any{"file_name": "chunked.bin", "total_size": len(content), "total_chunks": chunks, "url_path": "chunked"})
	resp := do("POST", "/api/upload/init", "application/json", bytes.NewReader(initBody))
	var started struct {
		UploadID string `json:"upload_id"`
	}
	if json.NewDecoder(resp.Body).Decode(&started); started.UploadID == "" {
		t.Fatalf("init failed: %d", resp.StatusCode)
	}
	sendChunk := func(i int, data []byte, chunkFirst bool) int {
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		writeChunk := func() { fw, _ := mw.CreateFormFile("chunk", "blob"); fw.Write(data) }
		if chunkFirst { // the server has to spool it
			writeChunk()
		}
		mw.WriteField("upload_id", started.UploadID)
		mw.WriteField("chunk_index", fmt.Sprint(i))
		if !chunkFirst {
			writeChunk()
		}
		mw.Close()
		return do("POST", "/api/upload/chunk", mw.FormDataContentType(), &b).StatusCode
	}
	if code := sendChunk(0, content[:1000], false); code != http.StatusBadRequest {
		t.Errorf("a short chunk was accepted: %d", code)
	}
	for i := chunks - 1; i >= 0; i-- {
		if code := sendChunk(i, content[i<<20:min(len(content), (i+1)<<20)], i%2 == 0); code != http.StatusOK {
			t.Fatalf("chunk %d: %d", i, code)
		}
	}
	assertNoPlaintext(t, "TOPSECRET", cfg.LocalStoragePath, chunkBaseDir())
	if resp := do("POST", "/api/upload/complete", "application/json", strings.NewReader(`{"upload_id":"`+started.UploadID+`"}`)); resp.StatusCode != http.StatusOK {
		t.Fatalf("complete: %d", resp.StatusCode)
	}
	assertNoPlaintext(t, "TOPSECRET", cfg.LocalStoragePath, chunkBaseDir())

	for _, name := range []string{"single", "chunked"} {
		got, _ := io.ReadAll(do("GET", "/f/"+name+"?raw=1", "", nil).Body)
		if !bytes.Equal(got, content) {
			t.Fatalf("%s: downloaded content differs (%d bytes)", name, len(got))
		}
		resp := do("GET", "/f/"+name+"?raw=1", "", nil, "Range", "bytes=1048570-1200000")
		got, _ = io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(got, content[1048570:1200001]) {
			t.Errorf("%s: wrong range answer: %d, %d bytes", name, resp.StatusCode, len(got))
		}
		if resp := do("HEAD", "/f/"+name+"?raw=1", "", nil); resp.ContentLength != int64(len(content)) {
			t.Errorf("%s: Content-Length %d, want %d", name, resp.ContentLength, len(content))
		}
	}
	if got, _ := io.ReadAll(do("GET", "/f/old?raw=1", "", nil).Body); string(got) != "old plain file" {
		t.Errorf("old file unreadable: %q", got)
	}

	// Another data key must neither work nor go unnoticed.
	if err := db.CheckFileKeys(ctx, srv.db); err != nil {
		t.Errorf("CheckFileKeys with the right key: %v", err)
	}
	db.SetDataKey(strings.Repeat("f", 64))
	if err := db.CheckFileKeys(ctx, srv.db); err == nil {
		t.Error("CheckFileKeys accepted a wrong key")
	}
	if resp := do("GET", "/f/single?raw=1", "", nil); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("wrong key: status %d", resp.StatusCode)
	}
}

func TestEncryptionNeedsDataKey(t *testing.T) {
	srv, cfg, _, _ := setupTestServer(t)
	srv.configPath = filepath.Join(t.TempDir(), "config.json")
	t.Setenv("FL_DATA_KEY", "")
	db.SetDataKey("")
	_, do := sessionClient(t, srv)
	form := "encryption_settings_present=1&encrypt_files=on&max_upload_size_mb=0&chunk_threshold_mb=50&chunk_size_mb=10"
	resp := do("POST", "/settings/action/storage", "application/x-www-form-urlencoded", strings.NewReader(form))
	if cfg.EncryptFiles || !strings.Contains(resp.Header.Get("Location"), "error=Encryption+needs") {
		t.Fatalf("encryption without a key: %t, %s", cfg.EncryptFiles, resp.Header.Get("Location"))
	}
	db.SetDataKey(testDataKey)
	t.Cleanup(func() { db.SetDataKey("") })
	do("POST", "/settings/action/storage", "application/x-www-form-urlencoded", strings.NewReader(form))
	if !cfg.EncryptFiles {
		t.Fatal("encryption was not turned on")
	}
	// Clients that do not know the setting must not turn it off by accident.
	do("POST", "/settings/action/storage", "application/x-www-form-urlencoded", strings.NewReader("max_upload_size_mb=0"))
	if !cfg.EncryptFiles {
		t.Fatal("an unrelated request turned encryption off")
	}
}

func TestStorageDriveCannotPointToPrivateDirs(t *testing.T) {
	srv, cfg, _, _ := setupTestServer(t)
	dir := t.TempDir()
	srv.configPath = filepath.Join(dir, "config.json")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip(err)
	}
	_, do := sessionClient(t, srv)
	for _, path := range []string{dir, link, "/etc", "data", "./data"} {
		drives, _ := json.Marshal([]config.Drive{{ID: "x", Name: "x", Type: "local", LocalStoragePath: path}})
		resp := do("POST", "/settings/action/storage", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"drives_json": {string(drives)}, "default_drive_id": {"x"}}.Encode()))
		if !strings.Contains(resp.Header.Get("Location"), "error=Invalid+storage+path") {
			t.Errorf("%s was accepted: %s", path, resp.Header.Get("Location"))
		}
		for _, d := range cfg.Drives {
			if d.ID == "x" {
				t.Fatalf("drive with %s was saved", path)
			}
		}
	}
}

func post2FA(srv *Server, session, code, ip string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/login/2fa", strings.NewReader("code="+code))
	r.RemoteAddr = ip + ":1000"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "2fa_session", Value: session})
	rec := httptest.NewRecorder()
	srv.login2FAHandler(rec, r)
	return rec
}

func TestParallel2FAGuessesAreLimited(t *testing.T) {
	srv, _, user, ctx := setupTestServer(t)
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "x", AccountName: "a"})
	db.UpdateUserAuthData(ctx, srv.db, user.Username, key.Secret(), "")
	srv.login2FAStore.Store("sid", &twoFASession{Username: user.Username, ExpiresAt: time.Now().Add(time.Minute)})
	var evaluated atomic.Int64
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := post2FA(srv, "sid", fmt.Sprintf("%06d", i), "192.0.2.1")
			if strings.Contains(rec.Body.String(), "Invalid verification code") || strings.Contains(rec.Header().Get("Location"), "Too+many") {
				evaluated.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := evaluated.Load(); n > twoFAMaxAttempts {
		t.Errorf("%d guesses were checked, the limit is %d", n, twoFAMaxAttempts)
	}

	// New sessions from new addresses must not give unlimited guesses either.
	limited := false
	for i := range 20 {
		sid := fmt.Sprintf("s%d", i)
		srv.login2FAStore.Store(sid, &twoFASession{Username: user.Username, ExpiresAt: time.Now().Add(time.Minute)})
		limited = post2FA(srv, sid, "000000", fmt.Sprintf("192.0.2.%d", i+10)).Code == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("guessing codes from many addresses is not limited")
	}
}

func TestPasskeyChangesKeepUsedTOTPCodesUsed(t *testing.T) {
	srv, _, user, ctx := setupTestServer(t)
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "x", AccountName: "a"})
	db.UpdateUserAuthData(ctx, srv.db, user.Username, key.Secret(), "")
	code, _ := totp.GenerateCode(key.Secret(), time.Now())
	step, ok := matchTOTPStep(code, key.Secret(), time.Now())
	if !ok {
		t.Fatal("code does not match")
	}
	if consumed, err := db.TryConsumeTOTPStep(ctx, srv.db, user.Username, step); err != nil || !consumed {
		t.Fatalf("first use: %v %v", consumed, err)
	}
	if err := db.UpdateWebAuthnData(ctx, srv.db, user.Username, "[]"); err != nil {
		t.Fatal(err)
	}
	if consumed, _ := db.TryConsumeTOTPStep(ctx, srv.db, user.Username, step); consumed {
		t.Error("a used code became valid again")
	}
	if u, _ := db.GetUserByUsername(ctx, srv.db, user.Username); u.TOTPSecret != key.Secret() {
		t.Error("the TOTP secret changed")
	}
}

func TestReauthenticationIsRequiredAndLimited(t *testing.T) {
	srv, _, user, ctx := setupTestServer(t)
	begin := func(body string) int {
		r := httptest.NewRequest("POST", "/webauthn/register/begin", strings.NewReader(body)).WithContext(ctx)
		rec := httptest.NewRecorder()
		srv.webAuthnRegisterBegin(rec, r)
		return rec.Code
	}
	if code := begin(""); code != http.StatusForbidden {
		t.Errorf("passkey registration without a password: %d", code)
	}
	if code := begin(`{"current_password":"Password123!"}`); code != http.StatusOK {
		t.Errorf("passkey registration with the password: %d", code)
	}

	// A stolen session must not be able to guess the code that turns 2FA off.
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "x", AccountName: "a"})
	db.UpdateUserAuthData(ctx, srv.db, user.Username, key.Secret(), "")
	fresh, _ := db.GetUserByUsername(ctx, srv.db, user.Username)
	blocked := false
	for range loginMaxAttempts + 1 {
		r := httptest.NewRequest("POST", "/settings/2fa/disable", strings.NewReader("code=000000")).WithContext(withUser(context.Background(), fresh))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.totpDisableHandler(rec, r)
		blocked = strings.Contains(rec.Header().Get("Location"), "Too+many")
	}
	if !blocked {
		t.Error("guessing the code that disables 2FA is not limited")
	}
}

func TestSessionOfDeletedUserDoesNotFitNamesake(t *testing.T) {
	srv, _, user, _ := setupTestServer(t)
	rec := httptest.NewRecorder()
	id := 4711 // not the admin's
	srv.writeSessionCookie(rec, "admin", &id, 0, srv.cfg.JWTKey, false)
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(rec.Result().Cookies()[0])
	if _, ok := srv.parseSession(r); ok {
		t.Error("a session of another account with the same name was accepted")
	}
	rec = httptest.NewRecorder()
	srv.writeSessionCookie(rec, "admin", &user.ID, 0, srv.cfg.JWTKey, false)
	r = httptest.NewRequest("GET", "/", nil)
	r.AddCookie(rec.Result().Cookies()[0])
	if _, ok := srv.parseSession(r); !ok {
		t.Error("the session of the right account was refused")
	}
}

func TestLoginLimits(t *testing.T) {
	if a, b := rateLimitIP("2001:db8:1:2::1"), rateLimitIP("2001:db8:1:2:ffff::9"); a != b {
		t.Errorf("addresses of one /64 are counted separately: %s, %s", a, b)
	}
	if a, b := rateLimitIP("192.0.2.1"), rateLimitIP("::ffff:192.0.2.1"); a != b {
		t.Errorf("IPv4 and mapped IPv4 differ: %s, %s", a, b)
	}
	if key := authRateKey("login", "192.0.2.1", strings.Repeat("a", 60000)); len(key) > 200 {
		t.Errorf("limiter key of %d bytes", len(key))
	}

	// Logging in to one's own account must not clear guesses made on others from the same address.
	l := newAuthRateLimiter()
	ip := authLimit{key: "ip", max: 3, window: time.Minute, lockout: time.Minute}
	now := time.Now()
	l.begin(now, ip)
	l.begin(now, ip)
	l.begin(now, ip)
	l.refund(ip)
	if l.begin(now, ip).denied {
		t.Error("a successful login counted as a failure")
	}
	if !l.begin(now, ip).denied {
		t.Error("the failures before a successful login were forgotten")
	}

	// Strangers can exhaust the shared counter of an account, but not that of a known browser.
	srv, _, _, _ := setupTestServer(t)
	rec := httptest.NewRecorder()
	srv.rememberDevice(rec, httptest.NewRequest("GET", "/login", nil), "admin")
	known := httptest.NewRequest("POST", "/login", nil)
	known.AddCookie(rec.Result().Cookies()[0])
	stranger := srv.accountLimit(httptest.NewRequest("POST", "/login", nil), "login", "admin", 1, time.Minute)
	if srv.accountLimit(known, "login", "admin", 1, time.Minute).key == stranger.key {
		t.Error("a known browser shares the counter with strangers")
	}
	if srv.accountLimit(known, "login", "other", 1, time.Minute).key != srv.accountLimit(httptest.NewRequest("POST", "/login", nil), "login", "other", 1, time.Minute).key {
		t.Error("the device cookie of one account works for another")
	}
}

func TestConcurrentUploadsRespectQuota(t *testing.T) {
	useChunkDir(t)
	srv, _, user, ctx := setupTestServer(t)
	user.StorageQuotaMB = 1
	st, id, err := srv.getUploadProvider("")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := fmt.Sprintf("Q%d", i)
			st.Save(ctx, key, strings.NewReader("x"))
			f := &db.File{OriginalName: key, URLPath: key, Size: 600 << 10, StorageType: id, StoragePath: key, UserID: user.ID}
			srv.recordUpload(httptest.NewRecorder(), httptest.NewRequest("POST", "/upload", nil), srv.db, st, user, f, true)
		}()
	}
	wg.Wait()
	if used, _ := db.GetUserTotalStorage(ctx, srv.db, user.ID); used != 600<<10 {
		t.Errorf("%d bytes stored with a quota of 1 MB", used)
	}
	items, _ := st.(storage.ListableProvider).List(ctx)
	if len(items) != 1 {
		t.Errorf("%d objects left in storage, want 1", len(items))
	}
}

func TestNoticesOnlyShowKnownTexts(t *testing.T) {
	get := func(q string) string {
		return noticeFrom(httptest.NewRequest("GET", "/login?error="+url.QueryEscape(q), nil), "error")
	}
	if got := get("Your account is locked, call +1 555 0100"); got != "" {
		t.Errorf("a foreign text is shown: %q", got)
	}
	// Every message used in a redirect must be known, or users would never see it.
	re := regexp.MustCompile(`[?&](?:error|success)=([^"#]+)["#]`)
	files, _ := filepath.Glob("*.go")
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, _ := os.ReadFile(f)
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			msg, err := url.QueryUnescape(m[1])
			if err != nil {
				t.Errorf("%s: %s: %v", f, m[1], err)
				continue
			}
			found++
			if get(msg) == "" {
				t.Errorf("%s: %q is neither translated nor listed in untranslatedNotices", f, msg)
			}
		}
	}
	if found < 40 {
		t.Errorf("only %d messages found, the pattern is probably outdated", found)
	}
}

func TestPrivatePagesAreNotCached(t *testing.T) {
	srv, _, _, _ := setupTestServer(t)
	_, do := sessionClient(t, srv)
	for _, path := range []string{"/", "/files", "/settings/account", "/login"} {
		if cc := do("GET", path, "", nil).Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
			t.Errorf("%s: Cache-Control %q", path, cc)
		}
	}
}

func TestTLSPostQuantumKeyExchange(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := serverTLSConfig()
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { c.(*tls.Conn).Handshake(); c.Close() }(c)
		}
	}()
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	dial := func(c *tls.Config) (tls.ConnectionState, error) {
		c.RootCAs, c.ServerName = pool, "localhost"
		conn, err := tls.Dial("tcp", ln.Addr().String(), c)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.ConnectionState(), nil
	}
	for name, tc := range map[string]struct {
		client *tls.Config
		want   tls.CurveID
	}{
		"browser with post-quantum support": {&tls.Config{}, tls.X25519MLKEM768},
		"P-256 hybrid":                      {&tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768}}, tls.SecP256r1MLKEM768},
		"P-384 hybrid":                      {&tls.Config{CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}}, tls.SecP384r1MLKEM1024},
		"client without it":                 {&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, tls.X25519},
		"TLS 1.2 client":                    {&tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP256}}, tls.CurveP256},
	} {
		if st, err := dial(tc.client); err != nil || st.CurveID != tc.want {
			t.Errorf("%s: key exchange %v, want %v (%v)", name, st.CurveID, tc.want, err)
		}
	}
	if _, err := dial(&tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}); err == nil {
		t.Error("TLS 1.1 was accepted")
	}
}

// The wizard's storage choice used to lose against the default drive made while loading the config.
func TestSetupUsesTheChosenStorage(t *testing.T) {
	dir := t.TempDir()
	chosen := filepath.Join(dir, "chosen")
	for name, form := range map[string]string{
		"s3":    "storage_type=s3&s3_endpoint=http://127.0.0.1:1&s3_region=r&s3_bucket=b&s3_access_key=a&s3_secret_key=s&s3_protocol=http",
		"local": "storage_type=local&local_path=" + url.QueryEscape(chosen),
	} {
		defaults := config.DefaultConfig()
		cfg := &defaults
		cfg.DBType = "sqlite"
		cfg.SQLiteURL = ":memory:"
		cfg.LocalStoragePath = filepath.Join(dir, "default")
		cfg.EnsureDrives()
		database, err := db.InitDB(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer database.Close()
		if err := db.Migrate(context.Background(), database, "sqlite"); err != nil {
			t.Fatal(err)
		}
		srv := New(cfg, database)
		srv.configPath = filepath.Join(t.TempDir(), "config.json")
		srv.setupToken = "tok"
		r := httptest.NewRequest("POST", "/setup", strings.NewReader("setup_token=tok&username=admin&password=StrongPass123!&confirm_password=StrongPass123!&"+form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.setupHandler(rec, r)
		if rec.Code != http.StatusFound {
			t.Fatalf("%s: setup answered %d", name, rec.Code)
		}
		if d := cfg.Drives[0]; d.Type != name || (name == "local" && d.LocalStoragePath != chosen) {
			t.Errorf("%s: files would go to %s %s", name, d.Type, d.LocalStoragePath)
		}
		_, isS3 := srv.getProvider("default").(*storage.S3Provider)
		if isS3 != (name == "s3") {
			t.Errorf("%s: provider is %T", name, srv.getProvider("default"))
		}
	}
}
