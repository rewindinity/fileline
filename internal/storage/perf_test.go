package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/iotest"

	fileline_config "fileline/internal/config"
)

func TestWriteAtFrom(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ctx := context.Background()
	data := bytes.Repeat([]byte("0123456789abcdef"), (600<<10)/16) // spans several buffers

	// Many short reads still end up as the exact bytes at the exact offset
	n, err := writeAtFrom(ctx, f, 100, iotest.HalfReader(bytes.NewReader(data)), int64(len(data)))
	if err != nil || n != int64(len(data)) {
		t.Fatalf("writeAtFrom = %d, %v", n, err)
	}
	got := make([]byte, len(data))
	if _, err := f.ReadAt(got, 100); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("stored bytes differ (err %v)", err)
	}

	// One byte over the limit is reported, and nothing beyond it is read
	if n, err := writeAtFrom(ctx, f, 0, bytes.NewReader(data), 1000); err != nil || n != 1001 {
		t.Errorf("oversized chunk: got %d, %v; want 1001, nil", n, err)
	}

	// A connection cut in the middle of a chunk must not look like its end
	cut := io.MultiReader(bytes.NewReader(data[:10]), iotest.ErrReader(io.ErrUnexpectedEOF))
	if n, err := writeAtFrom(ctx, f, 0, cut, 1000); !errors.Is(err, io.ErrUnexpectedEOF) || n != 10 {
		t.Errorf("truncated chunk: got %d, %v; want 10, ErrUnexpectedEOF", n, err)
	}
}

// S3 answers 411 to parts sent with "Transfer-Encoding: chunked", so every part must declare its size.
func TestS3MultipartDeclaresPartSizes(t *testing.T) {
	var mu sync.Mutex
	sizes := map[string]int64{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, `<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>`)
			return
		}
		mu.Lock()
		sizes[r.URL.Query().Get("partNumber")] = r.ContentLength
		mu.Unlock()
		w.Header().Set("ETag", `"etag"`)
	}))
	defer ts.Close()

	ctx := context.Background()
	p, err := NewS3ProviderFromDrive(ctx, fileline_config.Drive{
		ID: "s3", Type: "s3", Enabled: true, S3Endpoint: ts.URL, S3Region: "us-east-1",
		S3Bucket: "bucket", S3AccessKey: "KEY", S3SecretKey: "SECRET", S3Protocol: "http",
	})
	if err != nil {
		t.Fatal(err)
	}
	const chunk, total = 6 << 20, 11 << 20
	staged, err := p.CreateStaged(ctx, "upload", "key", total, chunk)
	if err != nil {
		t.Fatal(err)
	}
	for i, size := range []int64{chunk, total - chunk} {
		// io.MultiReader hides Len and Seek, like a multipart part of a client request
		body := io.MultiReader(bytes.NewReader(make([]byte, size)))
		if n, err := staged.WriteChunk(ctx, i, int64(i)*chunk, body, chunk); err != nil || n != size {
			t.Fatalf("WriteChunk(%d) = %d, %v", i, n, err)
		}
	}
	if sizes["1"] != chunk || sizes["2"] != total-chunk {
		t.Errorf("Content-Length per part = %v, want %d and %d", sizes, chunk, total-chunk)
	}
}
