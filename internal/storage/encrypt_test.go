package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// memProvider is an S3-like provider: ranges, but no random access.
type memProvider struct {
	objects map[string][]byte
	ranges  []string
}

func (m *memProvider) Save(_ context.Context, key string, r io.Reader) error {
	b, err := io.ReadAll(r)
	m.objects[key] = b
	return err
}
func (m *memProvider) Get(_ context.Context, key string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m.objects[key])), nil
}
func (m *memProvider) Delete(_ context.Context, key string) error { delete(m.objects, key); return nil }
func (m *memProvider) Head(_ context.Context, key string) (*RangedObject, error) {
	return &RangedObject{ContentLength: int64(len(m.objects[key]))}, nil
}
func (m *memProvider) GetRange(_ context.Context, key, rng string) (*RangedObject, error) {
	m.ranges = append(m.ranges, rng)
	var from int
	for _, c := range strings.TrimSuffix(strings.TrimPrefix(rng, "bytes="), "-") {
		from = from*10 + int(c-'0')
	}
	b := m.objects[key][from:]
	return &RangedObject{Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b)), IsPartial: true}, nil
}

func testLocal(t *testing.T, dir string) *LocalProvider {
	t.Helper()
	p, err := NewLocalProvider(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testCipher(t *testing.T, fill byte) *FileCipher {
	t.Helper()
	c, err := NewFileCipher(bytes.Repeat([]byte{fill}, FileKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rng := rand.NewChaCha8([32]byte{byte(n)})
	rng.Read(b)
	return b
}

func TestEncryptedRoundTripAndRanges(t *testing.T) {
	ctx := context.Background()
	local := testLocal(t, t.TempDir())
	mem := &memProvider{objects: map[string][]byte{}}
	c := testCipher(t, 1)
	for _, size := range []int{0, 1, SegmentSize - 1, SegmentSize, SegmentSize + 1, 5*SegmentSize + 777} {
		plain := randomBytes(size)
		for name, p := range map[string]Provider{"local": local, "s3-like": mem} {
			_ = p.Delete(ctx, "OBJ")
			if err := p.Save(ctx, "OBJ", c.Encrypt(bytes.NewReader(plain), 0)); err != nil {
				t.Fatal(err)
			}
			raw, err := p.Get(ctx, "OBJ")
			if err != nil {
				t.Fatal(err)
			}
			stored, _ := io.ReadAll(raw)
			raw.Close()
			if int64(len(stored)) != EncryptedSize(int64(size)) {
				t.Fatalf("%s/%d: stored %d bytes, EncryptedSize says %d", name, size, len(stored), EncryptedSize(int64(size)))
			}
			if size > 64 && bytes.Contains(stored, plain[:64]) {
				t.Fatalf("%s/%d: plaintext found in the stored object", name, size)
			}
			f, err := OpenDecrypted(ctx, p, "OBJ", c, int64(size))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("%s/%d: round trip failed: %v", name, size, err)
			}
			for _, off := range []int{size - 1, size / 2, SegmentSize, 0, 3*SegmentSize - 2} {
				if off < 0 || off >= size {
					continue
				}
				if _, err := f.Seek(int64(off), io.SeekStart); err != nil {
					t.Fatal(err)
				}
				want := plain[off:min(size, off+SegmentSize+10)]
				got := make([]byte, len(want))
				if _, err := io.ReadFull(f, got); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("%s/%d: wrong data at offset %d: %v", name, size, off, err)
				}
			}
			f.Close()
		}
	}
	if len(mem.ranges) == 0 {
		t.Error("seeking in an S3-like object should use range requests")
	}
}

func TestEncryptedTamperingIsDetected(t *testing.T) {
	ctx := context.Background()
	c := testCipher(t, 1)
	plain := randomBytes(3 * SegmentSize)
	enc, err := io.ReadAll(c.Encrypt(bytes.NewReader(plain), 0))
	if err != nil {
		t.Fatal(err)
	}
	const seg = SegmentSize + segmentOverhead
	flipped := bytes.Clone(enc)
	flipped[seg+100] ^= 1
	swapped := append(append(bytes.Clone(enc[seg:2*seg]), enc[:seg]...), enc[2*seg:]...)
	cases := map[string]struct {
		data []byte
		c    *FileCipher
	}{
		"bit flip":         {flipped, c},
		"swapped segments": {swapped, c},
		"truncated":        {enc[:2*seg], c},
		"appended":         {append(bytes.Clone(enc), enc[:seg]...), c},
		"wrong key":        {enc, testCipher(t, 2)},
	}
	for name, tc := range cases {
		mem := &memProvider{objects: map[string][]byte{"K": tc.data}}
		f, err := OpenDecrypted(ctx, mem, "K", tc.c, int64(len(plain)))
		if err == nil {
			_, err = io.ReadAll(f)
		}
		if !errors.Is(err, ErrCorrupted) {
			t.Errorf("%s: got %v, want ErrCorrupted", name, err)
		}
	}
}

func TestEncryptNonces(t *testing.T) {
	c := testCipher(t, 1)
	enc := func(b []byte, seg int64) []byte {
		out, err := io.ReadAll(c.Encrypt(bytes.NewReader(b), seg))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	a, b := randomBytes(1000), randomBytes(1001)[:1000]
	if !bytes.Equal(enc(a, 3), enc(a, 3)) {
		t.Error("a repeated chunk must produce the same bytes")
	}
	if bytes.Equal(enc(a, 3)[:segmentNonce], enc(b, 3)[:segmentNonce]) {
		t.Error("nonce reused for different content")
	}
	if bytes.Equal(enc(a, 3)[:segmentNonce], enc(a, 4)[:segmentNonce]) {
		t.Error("nonce reused for a different segment")
	}
}

type failingReader struct{ data io.Reader }

func (f failingReader) Read(p []byte) (int, error) {
	n, err := f.data.Read(p)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func TestEncryptPassesOnReadErrors(t *testing.T) {
	r := testCipher(t, 1).Encrypt(failingReader{bytes.NewReader(randomBytes(SegmentSize + 5))}, 0)
	if _, err := io.ReadAll(r); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a cut upload was sealed as complete: %v", err)
	}
}

func TestEncryptedStagedUploadOutOfOrder(t *testing.T) {
	ctx := context.Background()
	const chunk = 1 << 20
	plain := randomBytes(3*chunk + 12345)
	size := int64(len(plain))
	dir := t.TempDir()
	p := testLocal(t, dir)
	c := testCipher(t, 7)
	inner, err := p.CreateStaged(ctx, "UP", "OBJ", EncryptedSize(size), EncryptedSize(chunk))
	if err != nil {
		t.Fatal(err)
	}
	up := NewEncryptedStagedUpload(inner, c)
	for _, i := range []int{3, 1, 0, 2} {
		part := plain[i*chunk : min(len(plain), (i+1)*chunk)]
		if i == 1 { // a complete chunk followed by a retry that is cut off
			if _, err := up.WriteChunk(ctx, i, int64(i*chunk), bytes.NewReader(part), chunk); err != nil {
				t.Fatal(err)
			}
			if _, err := up.WriteChunk(ctx, i, int64(i*chunk), failingReader{bytes.NewReader(part[:chunk/2+99])}, chunk); err == nil {
				t.Fatal("a cut chunk was accepted")
			}
			continue
		}
		n, err := up.WriteChunk(ctx, i, int64(i*chunk), bytes.NewReader(part), chunk)
		if err != nil || n != int64(len(part)) {
			t.Fatalf("chunk %d: n=%d err=%v", i, n, err)
		}
	}
	if err := up.Commit(ctx, "OBJ", size); err != nil {
		t.Fatal(err)
	}
	f, err := OpenDecrypted(ctx, p, "OBJ", c, size)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("content differs: %v", err)
	}
}

func TestRemoveStaleUploads(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-48 * time.Hour)
	for name, stale := range map[string]bool{".tmp_upload_old": true, ".tmp_upload_new": false, "USERFILE": true} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if stale {
			os.Chtimes(path, old, old)
		}
	}
	if n := testLocal(t, dir).RemoveStaleUploads(24 * time.Hour); n != 1 {
		t.Errorf("removed %d files, want 1", n)
	}
	for name, want := range map[string]bool{".tmp_upload_old": false, ".tmp_upload_new": true, "USERFILE": true} {
		if _, err := os.Stat(filepath.Join(dir, name)); (err == nil) != want {
			t.Errorf("%s exists = %v, want %v", name, err == nil, want)
		}
	}
}
