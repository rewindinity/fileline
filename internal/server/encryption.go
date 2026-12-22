package server

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"time"

	"fileline/internal/db"
	"fileline/internal/logger"
	"fileline/internal/storage"
)

// staleUploadAge is how old a temporary file must be before it counts as left behind. Uploads in
// progress are given up after chunkUploadTTL, so this never touches a live one.
const staleUploadAge = 24 * time.Hour

func (s *Server) encryptionEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg != nil && s.cfg.EncryptFiles
}

// newFileEncryption creates the key for a file about to be stored under storageKey. The returned
// string is what the database keeps.
func newFileEncryption(storageKey string) (*storage.FileCipher, string, error) {
	key, wrapped, err := db.NewFileKey(storageKey)
	if err != nil {
		return nil, "", err
	}
	c, err := storage.NewFileCipher(key)
	return c, wrapped, err
}

// openEncryptedFile returns the decrypted content of a file stored with encryption.
func openEncryptedFile(ctx context.Context, st storage.Provider, f *db.File) (io.ReadSeekCloser, error) {
	key, err := db.UnwrapFileKey(f.EncKey, f.StoragePath)
	if err != nil {
		return nil, err
	}
	c, err := storage.NewFileCipher(key)
	if err != nil {
		return nil, err
	}
	return storage.OpenDecrypted(ctx, st, f.StoragePath, c, f.Size)
}

// spoolFile is a temporary file in the chunk directory.
type spoolFile struct{ *os.File }

func newSpoolFile() (*spoolFile, error) {
	dir := chunkBaseDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, "spool_*")
	if err != nil {
		return nil, err
	}
	return &spoolFile{f}, nil
}

func (f *spoolFile) discard() {
	_ = f.File.Close()
	_ = os.Remove(f.File.Name())
}

var errNoUploadFile = errors.New("no file in upload form")

// encryptedForm is an upload form whose file was encrypted while it was received. The plaintext never
// touches the disk, unlike with http.Request.ParseMultipartForm.
type encryptedForm struct {
	spool    *spoolFile
	fileName string
	size     int64 // of the plaintext
}

// parseEncryptedForm reads a multipart upload, encrypting the part "file" with c. The other fields end
// up in r.Form. The caller discards the spool.
func parseEncryptedForm(r *http.Request, c *storage.FileCipher) (*encryptedForm, error) {
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, err
	}
	form := &encryptedForm{}
	fail := func(err error) (*encryptedForm, error) {
		if form.spool != nil {
			form.spool.discard()
		}
		return nil, err
	}
	values := url.Values{}
	fieldBytes := int64(maxJSONOrFormBodyBytes)
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fail(err)
		}
		if part.FormName() == "file" && part.FileName() != "" && form.spool == nil {
			if form.spool, err = newSpoolFile(); err != nil {
				return fail(err)
			}
			form.fileName = part.FileName()
			plain := &countingReader{r: part}
			if _, err := io.Copy(form.spool.File, c.Encrypt(plain, 0)); err != nil {
				return fail(err)
			}
			form.size = plain.n
			continue
		}
		b, err := io.ReadAll(io.LimitReader(part, fieldBytes+1))
		if err != nil {
			return fail(err)
		}
		if fieldBytes -= int64(len(b)); fieldBytes < 0 {
			return fail(multipart.ErrMessageTooLarge)
		}
		values.Add(part.FormName(), string(b))
	}
	if form.spool == nil {
		return nil, errNoUploadFile
	}
	if _, err := form.spool.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	r.Form = values
	return form, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// removeStaleUploads deletes temporary files of uploads that were cut off by a crash or restart:
// nothing else would ever remove them, and they contain user data.
func (s *Server) removeStaleUploads() {
	removed := storage.RemoveStaleFiles(chunkBaseDir(), staleUploadAge, storage.StaleChunkPrefixes()...)
	s.mu.RLock()
	providers := make([]storage.Provider, 0, len(s.storageDrives))
	for _, p := range s.storageDrives {
		providers = append(providers, p)
	}
	s.mu.RUnlock()
	for _, p := range providers {
		if c, ok := p.(storage.StaleCleaner); ok {
			removed += c.RemoveStaleUploads(staleUploadAge)
		}
	}
	if removed > 0 {
		logger.Info("Removed %d temporary file(s) of interrupted uploads", removed)
	}
}

// spoolChunk stores a chunk that arrived before the fields saying where it belongs. It is encrypted
// with a key that only exists in memory, so nothing readable is left on the disk.
func spoolChunk(ctx context.Context, part io.Reader) (io.Reader, func(), error) {
	key := make([]byte, storage.FileKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, err
	}
	c, err := storage.NewFileCipher(key)
	if err != nil {
		return nil, nil, err
	}
	spool, err := newSpoolFile()
	if err != nil {
		return nil, nil, err
	}
	plain := &countingReader{r: part}
	if _, err := io.Copy(spool.File, c.Encrypt(plain, 0)); err != nil {
		spool.discard()
		return nil, nil, err
	}
	rd, err := storage.OpenDecrypted(ctx, spoolProvider{spool}, "spool", c, plain.n)
	if err != nil {
		spool.discard()
		return nil, nil, err
	}
	return rd, spool.discard, nil
}

// spoolProvider lets storage.OpenDecrypted read a spool file.
type spoolProvider struct{ f *spoolFile }

func (p spoolProvider) Open(context.Context, string) (io.ReadSeekCloser, error) { return p.f.File, nil }
func (p spoolProvider) Get(context.Context, string) (io.ReadCloser, error)      { return p.f.File, nil }
func (p spoolProvider) Save(context.Context, string, io.Reader) error           { return errors.ErrUnsupported }
func (p spoolProvider) Delete(context.Context, string) error                    { return errors.ErrUnsupported }
