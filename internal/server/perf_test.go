package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"fileline/internal/db"
	"fileline/internal/logger"
	"fileline/web"
)

// readFromRecorder records which sources reach the underlying writer's ReadFrom.
type readFromRecorder struct {
	*httptest.ResponseRecorder
	fileSteps []int64
}

func (r *readFromRecorder) ReadFrom(src io.Reader) (int64, error) {
	lr, ok := src.(*io.LimitedReader)
	if ok {
		if _, isFile := lr.R.(*os.File); isFile {
			r.fileSteps = append(r.fileSteps, lr.N)
		}
	}
	return io.Copy(r.ResponseRecorder.Body, src)
}

func TestDownloadHandsFilesToTheKernel(t *testing.T) {
	srv, _, user, ctx := setupTestServer(t)
	payload := bytes.Repeat([]byte("0123456789abcdef"), (9<<20)/16) // more than two 4 MiB steps
	if err := srv.storage.Save(ctx, "BIGKEY", bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertFile(ctx, srv.db, &db.File{OriginalName: "big.bin", URLPath: "big", Size: int64(len(payload)), StorageType: "local", StoragePath: "BIGKEY", UserID: user.ID}); err != nil {
		t.Fatal(err)
	}

	defer logger.SetDebug(logger.IsDebug())
	logger.SetOutput(io.Discard, io.Discard)
	defer logger.ResetOutput()
	for _, debug := range []bool{false, true} {
		logger.SetDebug(debug)

		rec := &readFromRecorder{ResponseRecorder: httptest.NewRecorder()}
		srv.httpServer.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/f/big?raw=1", nil))
		if want := []int64{4 << 20, 4 << 20, 1 << 20}; !slices.Equal(rec.fileSteps, want) {
			t.Errorf("debug=%t: file steps passed to ReadFrom = %v, want %v", debug, rec.fileSteps, want)
		}
		if !bytes.Equal(rec.Body.Bytes(), payload) {
			t.Errorf("debug=%t: body differs from the stored file", debug)
		}

		// The same over a real connection, whole and as a range crossing a step boundary
		ts := httptest.NewServer(srv.httpServer.Handler)
		for _, rng := range [][2]int{{0, len(payload) - 1}, {4<<20 - 7, 8<<20 + 5}, {10, 20}} {
			req, _ := http.NewRequest("GET", ts.URL+"/f/big?raw=1", nil)
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", rng[0], rng[1]))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusPartialContent || !bytes.Equal(got, payload[rng[0]:rng[1]+1]) {
				t.Errorf("debug=%t range %v: status %d, %d bytes, err %v", debug, rng, resp.StatusCode, len(got), err)
			}
		}
		ts.Close()
	}
}

func TestGuestPageCache(t *testing.T) {
	srv, cfg, _, ctx := setupTestServer(t)
	get := func(path, lang string, authCtx context.Context) string {
		req := httptest.NewRequest("GET", path, nil)
		if lang != "" {
			req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
		}
		if authCtx != nil {
			req = req.WithContext(authCtx)
		}
		rr := httptest.NewRecorder()
		srv.serveFileHandler(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, rr.Code)
		}
		return rr.Body.String()
	}

	first := get("/f/missing", "", nil)
	if n := len(srv.guestPages.pages); n != 1 {
		t.Fatalf("expected 1 cached page, got %d", n)
	}
	if second := get("/f/other", "", nil); second != first {
		t.Error("cached guest page differs from the rendered one")
	}
	if pl := get("/f/missing", "pl", nil); pl == first || !strings.Contains(pl, `lang="pl"`) {
		t.Error("language must be part of the cache key")
	}

	srv.mu.Lock()
	cfg.Theme = "light-blue"
	srv.mu.Unlock()
	if themed := get("/f/missing", "", nil); !strings.Contains(themed, "theme-light-blue") {
		t.Error("a theme change must be visible immediately")
	}

	// Neither made-up languages nor logged-in users may create entries
	before := len(srv.guestPages.pages)
	get("/f/missing", "made-up", nil)
	if body := get("/f/missing", "", ctx); !strings.Contains(body, "/logout") {
		t.Error("logged-in users must get the 404 page with their navigation")
	}
	if after := len(srv.guestPages.pages); after != before {
		t.Errorf("cache grew from %d to %d entries", before, after)
	}
}

// Fails when a cached template starts using a setting that is missing from guestPageKey.
func TestGuestPageKeyCoversTemplateSettings(t *testing.T) {
	known := []string{"Theme", "CustomAccentHex", "CustomLogo", "BlockIndexing"}
	field := regexp.MustCompile(`\.Config\.(\w+)`)
	for _, name := range []string{"base.html", "404.html", "login.html"} {
		src, err := fs.ReadFile(web.Templates(), name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range field.FindAllStringSubmatch(string(src), -1) {
			if !slices.Contains(known, m[1]) {
				t.Errorf("%s uses .Config.%s: add it to guestPageKey and to this list", name, m[1])
			}
		}
	}
}

func TestLogoAndStaticRevalidation(t *testing.T) {
	srv, _, _, _ := setupTestServer(t)
	for _, path := range []string{"/logo", "/static/css/style.css"} {
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		etag := rr.Header().Get("ETag")
		if rr.Code != http.StatusOK || etag == "" {
			t.Fatalf("GET %s = %d, ETag %q", path, rr.Code, etag)
		}
		// Proxies that compress responses turn the ETag into a weak one
		for _, inm := range []string{etag, "W/" + etag} {
			req := httptest.NewRequest("GET", path, nil)
			req.Header.Set("If-None-Match", inm)
			rr = httptest.NewRecorder()
			srv.httpServer.Handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusNotModified || rr.Body.Len() != 0 {
				t.Errorf("GET %s with If-None-Match %s = %d (%d bytes), want an empty 304", path, inm, rr.Code, rr.Body.Len())
			}
		}
	}
}

func TestFormatHTMLSingleLine_Blocks(t *testing.T) {
	cases := map[string]string{
		"<p>a</p>\n  <p>b</p>\n":                                        "<p>a</p><p>b</p>",
		"text\n  more\n":                                                "text more",
		"<PRE>\n  keep\n   this\n</Pre>\n<b>x</b>":                      "<PRE>\n  keep\n   this\n</Pre><b>x</b>",
		"<textarea>\n a\n\n b</textarea>\n<i>y</i>":                     "<textarea>\n a\n\n b</textarea><i>y</i>",
		"<div>\n<script>\n  let a = 1\n  f(a)\n</script>\n</div>":       "<div><script>let a = 1;f(a)</script></div>",
		"<style>\n a {\n  color: red;\n }\n</STYLE>":                    "<style>a {color: red;}</STYLE>",
		"<p>1</p><script src=\"/x.js\"></script>\n<p>2</p>":             "<p>1</p><script src=\"/x.js\"></script><p>2</p>",
		"<script>\n var s = '<style>';\n</script>\n<p>after script</p>": "<script>var s = '<style>';</script><p>after script</p>",
	}
	for in, want := range cases {
		if got := string(formatHTMLSingleLine([]byte(in))); got != want {
			t.Errorf("formatHTMLSingleLine(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}
