package storage

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
)

// Encrypted objects are a sequence of independently sealed segments:
//
//	nonce (12 bytes) | AES-256-GCM ciphertext (up to 64 KiB) | tag (16 bytes)
//
// Every file has its own random key, so segments cannot be moved between files, and the segment index
// is authenticated, so they cannot be reordered within one. The plaintext size comes from the
// database: a truncated object fails to decrypt instead of looking like a shorter file. Fixed-size
// segments keep HTTP ranges and parallel chunk uploads possible.
//
// A chunk may be uploaded again with the same key and index, so the nonce is a keyed hash of the index
// and the content: different content gets a different nonce, and a repeated chunk produces the same
// bytes, so a retry that is cut off cannot damage what an earlier attempt already stored.
const (
	// SegmentSize is the plaintext size of a segment. Upload chunks must be a multiple of it.
	SegmentSize     = 64 << 10
	segmentNonce    = 12
	segmentTag      = 16
	segmentOverhead = segmentNonce + segmentTag
	segmentAAD      = "fileline-segment-v1"
	nonceKeyInfo    = "fileline segment nonce v1"

	// FileKeySize is the size of a per-file key in bytes (AES-256).
	FileKeySize = 32
)

// ErrCorrupted is returned when an encrypted object does not have the expected size or was modified.
var ErrCorrupted = errors.New("storage: encrypted object is damaged or was modified")

// EncryptedSize returns the stored size of an encrypted object with n bytes of content.
func EncryptedSize(n int64) int64 {
	if n <= 0 {
		return 0
	}
	return n + (n+SegmentSize-1)/SegmentSize*segmentOverhead
}

// FileCipher encrypts and decrypts the content of one file.
type FileCipher struct {
	aead     cipher.AEAD
	nonceKey []byte
}

// NewFileCipher creates a cipher from a per-file key.
func NewFileCipher(key []byte) (*FileCipher, error) {
	if len(key) != FileKeySize {
		return nil, fmt.Errorf("storage: file key must be %d bytes", FileKeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceKey, err := hkdf.Key(sha256.New, key, nil, nonceKeyInfo, sha256.Size)
	if err != nil {
		return nil, err
	}
	return &FileCipher{aead: aead, nonceKey: nonceKey}, nil
}

func segmentAdditionalData(segment int64) []byte {
	return binary.BigEndian.AppendUint64([]byte(segmentAAD), uint64(segment))
}

// Encrypt returns a reader with the encrypted form of r, whose first byte is the start of segment
// first. Errors of r are passed on, so an interrupted upload is never sealed as a complete one.
func (c *FileCipher) Encrypt(r io.Reader, first int64) io.Reader {
	return &encryptReader{c: c, src: r, segment: first, mac: hmac.New(sha256.New, c.nonceKey)}
}

type encryptReader struct {
	c       *FileCipher
	src     io.Reader
	mac     hash.Hash
	segment int64
	plain   []byte
	sealed  []byte
	pos     int
	err     error
}

func (e *encryptReader) Read(p []byte) (int, error) {
	for e.pos == len(e.sealed) {
		if e.err != nil {
			return 0, e.err
		}
		if err := e.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, e.sealed[e.pos:])
	e.pos += n
	return n, nil
}

func (e *encryptReader) next() error {
	if e.plain == nil {
		e.plain = make([]byte, SegmentSize)
		e.sealed = make([]byte, 0, SegmentSize+segmentOverhead)
	}
	e.sealed, e.pos = e.sealed[:0], 0

	// Not io.ReadFull: it could not tell the end of src from a connection cut mid-segment.
	filled := 0
	for filled < len(e.plain) && e.err == nil {
		var n int
		n, e.err = e.src.Read(e.plain[filled:])
		filled += n
	}
	if e.err != nil && !errors.Is(e.err, io.EOF) {
		return e.err
	}
	if filled == 0 {
		return nil
	}
	aad := segmentAdditionalData(e.segment)
	e.mac.Reset()
	e.mac.Write(aad)
	e.mac.Write(e.plain[:filled])
	var sum [sha256.Size]byte
	nonce := e.mac.Sum(sum[:0])[:segmentNonce]
	e.sealed = e.c.aead.Seal(append(e.sealed, nonce...), nonce, e.plain[:filled], aad)
	e.segment++
	return nil
}

// openAtFunc returns the stored bytes of an object from offset to its end.
type openAtFunc func(offset int64) (io.ReadCloser, error)

// OpenDecrypted opens an encrypted object of size plaintext bytes for reading and seeking. Only the
// segments that are read are fetched and decrypted.
func OpenDecrypted(ctx context.Context, p Provider, key string, c *FileCipher, size int64) (io.ReadSeekCloser, error) {
	d := &decryptReader{c: c, size: size, loaded: -1}
	want := EncryptedSize(size)

	switch sp := p.(type) {
	case SeekableProvider:
		f, err := sp.Open(ctx, key)
		if err != nil {
			return nil, err
		}
		got, err := f.Seek(0, io.SeekEnd)
		if err == nil && got != want {
			err = fmt.Errorf("%w: %d bytes stored, want %d", ErrCorrupted, got, want)
		}
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		d.closer = f
		d.openAt = func(offset int64) (io.ReadCloser, error) {
			_, err := f.Seek(offset, io.SeekStart)
			return io.NopCloser(f), err
		}
	case RangeProvider:
		head, err := sp.Head(ctx, key)
		if err != nil {
			return nil, err
		}
		if head.ContentLength != want {
			return nil, fmt.Errorf("%w: %d bytes stored, want %d", ErrCorrupted, head.ContentLength, want)
		}
		d.openAt = func(offset int64) (io.ReadCloser, error) {
			if offset == 0 {
				return p.Get(ctx, key)
			}
			obj, err := sp.GetRange(ctx, key, fmt.Sprintf("bytes=%d-", offset))
			if err != nil {
				return nil, err
			}
			if !obj.IsPartial {
				_ = obj.Body.Close()
				return nil, errors.New("storage: backend ignored the requested range")
			}
			return obj.Body, nil
		}
	default:
		d.openAt = func(offset int64) (io.ReadCloser, error) {
			body, err := p.Get(ctx, key)
			if err != nil {
				return nil, err
			}
			if _, err := io.CopyN(io.Discard, body, offset); err != nil {
				_ = body.Close()
				return nil, err
			}
			return body, nil
		}
	}
	return d, nil
}

type decryptReader struct {
	c      *FileCipher
	openAt openAtFunc
	closer io.Closer
	size   int64
	pos    int64

	src     io.ReadCloser
	nextSeg int64 // segment src delivers next
	buf     []byte
	plain   []byte
	loaded  int64 // segment held in plain, -1 for none
}

func (d *decryptReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if d.pos >= d.size {
		return 0, io.EOF
	}
	segment := d.pos / SegmentSize
	if segment != d.loaded {
		if err := d.load(segment); err != nil {
			return 0, err
		}
	}
	n := copy(p, d.plain[d.pos-segment*SegmentSize:])
	d.pos += int64(n)
	return n, nil
}

func (d *decryptReader) load(segment int64) error {
	d.loaded = -1
	if d.src == nil || d.nextSeg != segment {
		d.closeSource()
		src, err := d.openAt(segment * (SegmentSize + segmentOverhead))
		if err != nil {
			return err
		}
		d.src, d.nextSeg = src, segment
	}
	if d.buf == nil {
		d.buf = make([]byte, min(d.size, SegmentSize)+segmentOverhead)
	}
	sealed := d.buf[:min(d.size-segment*SegmentSize, SegmentSize)+segmentOverhead]
	if _, err := io.ReadFull(d.src, sealed); err != nil {
		d.closeSource()
		return fmt.Errorf("storage: failed to read segment %d: %w", segment, err)
	}
	nonce, body := sealed[:segmentNonce], sealed[segmentNonce:]
	plain, err := d.c.aead.Open(body[:0], nonce, body, segmentAdditionalData(segment))
	if err != nil {
		d.closeSource()
		return fmt.Errorf("%w (segment %d)", ErrCorrupted, segment)
	}
	d.plain, d.loaded = plain, segment
	d.nextSeg++
	return nil
}

func (d *decryptReader) closeSource() {
	if d.src != nil {
		_ = d.src.Close()
		d.src = nil
	}
}

func (d *decryptReader) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += d.pos
	case io.SeekEnd:
		offset += d.size
	default:
		return 0, errors.New("storage: invalid whence")
	}
	if offset < 0 {
		return 0, errors.New("storage: negative position")
	}
	d.pos = offset
	return offset, nil
}

func (d *decryptReader) Close() error {
	d.closeSource()
	if d.closer != nil {
		return d.closer.Close()
	}
	return nil
}

// encryptedStagedUpload encrypts chunks on their way into another staged upload, which must have been
// created with EncryptedSize of the total and chunk sizes.
type encryptedStagedUpload struct {
	StagedUpload
	c *FileCipher
}

// NewEncryptedStagedUpload wraps inner so that only encrypted data reaches the storage backend.
func NewEncryptedStagedUpload(inner StagedUpload, c *FileCipher) StagedUpload {
	return &encryptedStagedUpload{StagedUpload: inner, c: c}
}

// WriteChunk takes plaintext offsets and limits and returns the number of plaintext bytes read.
func (u *encryptedStagedUpload) WriteChunk(ctx context.Context, chunkIndex int, offset int64, r io.Reader, maxBytes int64) (int64, error) {
	if offset%SegmentSize != 0 || maxBytes <= 0 {
		return 0, errors.New("storage: chunk is not aligned to encryption segments")
	}
	plain := &s3CountingReader{r: io.LimitReader(r, maxBytes+1)}
	_, err := u.StagedUpload.WriteChunk(ctx, chunkIndex, EncryptedSize(offset), u.c.Encrypt(plain, offset/SegmentSize), EncryptedSize(maxBytes))
	return plain.n, err
}

func (u *encryptedStagedUpload) Commit(ctx context.Context, storageKey string, expectedSize int64) error {
	return u.StagedUpload.Commit(ctx, storageKey, EncryptedSize(expectedSize))
}
