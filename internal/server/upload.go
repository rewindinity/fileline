package server

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"fileline/internal/db"
	"fileline/internal/logger"
	"fileline/internal/storage"
)

const (
	maxTotalChunks              = 10000
	maxConcurrentUploadsPerUser = 5
	chunkUploadTTL              = time.Hour
	defaultChunkSizeMB          = 10
	maxChunkSizeMB              = 4096     // S3 accepts parts of up to 5 GiB
	defaultMaxBodyBytes         = 1 << 20  // 1 MB default limit for non-upload routes
	maxJSONOrFormBodyBytes      = 64 << 10 // 64 KB limit for small JSON/form routes
	maxLogoUploadBytes          = 5 << 20  // 5 MB limit for custom logo uploads
)

// ChunkUpload holds metadata and progress of a chunked file upload
type ChunkUpload struct {
	mu            sync.Mutex
	ID            string
	StorageKey    string
	OriginalName  string
	CustomName    string
	URLPath       string
	TotalSize     int64
	TotalChunks   int
	ChunkSize     int64
	IsPrivate     bool
	StatsEnabled  bool
	DriveID       string
	UserID        int
	Received      []bool
	ChunkSizes    []int64
	BytesReceived int64
	Completing    bool
	TempDir       string
	CreatedAt     time.Time
	Staged        storage.StagedUpload
	EncKey        string // wrapped content key when the upload is encrypted
	Link          linkOptionsInput
	LinkPassword  string // bcrypt hash
}

func (s *Server) configuredChunkSizeBytes() int64 {
	s.mu.RLock()
	mb := defaultChunkSizeMB
	if s.cfg != nil && s.cfg.ChunkSizeMB > 0 {
		mb = s.cfg.ChunkSizeMB
	}
	s.mu.RUnlock()
	return int64(mb) << 20
}

func (s *Server) createStagedUpload(ctx context.Context, st storage.Provider, uploadID string, storageKey string, totalSize int64, chunkSize int64) (storage.StagedUpload, error) {
	if sp, ok := st.(storage.StagedProvider); ok {
		return sp.CreateStaged(ctx, uploadID, storageKey, totalSize, chunkSize)
	}
	return storage.NewDiskFallbackStagedUpload(chunkBaseDir(), uploadID, storageKey, totalSize, st)
}

// uploadReadBufferBytes sizes the reads from the client connection for file bodies. mime/multipart
// reads through a fixed 4 KiB buffer, which would otherwise mean one read syscall per 4 KiB.
const uploadReadBufferBytes = 256 << 10

var uploadReaderPool = sync.Pool{
	New: func() any { return bufio.NewReaderSize(nil, uploadReadBufferBytes) },
}

type bufferedBody struct {
	*bufio.Reader
	io.Closer
}

// bufferUploadBody puts a large pooled read buffer in front of r.Body. Call the returned function
// once the body is no longer read.
func bufferUploadBody(r *http.Request) (release func()) {
	br := uploadReaderPool.Get().(*bufio.Reader)
	orig := r.Body
	br.Reset(orig)
	r.Body = bufferedBody{Reader: br, Closer: orig}
	return func() {
		r.Body = orig
		br.Reset(nil)
		uploadReaderPool.Put(br)
	}
}

func isMaxBytesError(err error) bool {
	var maxBytesErr *http.MaxBytesError
	return errors.As(err, &maxBytesErr)
}

func (s *Server) uploadHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if _, ok := s.receiveUpload(w, r); ok {
		http.Redirect(w, r, "/", http.StatusFound)
	}
}

// receiveUpload stores the file of a multipart form and records it. If it returns false, it has written
// the response.
func (s *Server) receiveUpload(w http.ResponseWriter, r *http.Request) (*db.File, bool) {
	s.mu.RLock()
	maxSize := int64(s.cfg.MaxUploadSizeMB) * 1024 * 1024
	maxUploadMB := s.cfg.MaxUploadSizeMB
	s.mu.RUnlock()

	uploadBudget := transferBudget(maxSize)
	if maxSize <= 0 {
		uploadBudget = transferBudget(50 << 20)
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(uploadBudget))
	_ = rc.SetWriteDeadline(time.Now().Add(uploadBudget))

	if maxSize > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, maxSize+(1<<20))
	}

	storageKey := newStorageKey() // random, never derived from the client-supplied name
	var (
		file       io.Reader
		fileName   string
		actualSize int64
		encKey     string
	)
	releaseBody := bufferUploadBody(r)
	if s.encryptionEnabled() {
		c, wrapped, err := newFileEncryption(storageKey)
		if err != nil {
			releaseBody()
			s.internalError(w, r, "Failed to create a file encryption key", err)
			return nil, false
		}
		form, err := parseEncryptedForm(r, c)
		releaseBody()
		if err != nil {
			uploadFormError(w, err)
			return nil, false
		}
		defer form.spool.discard()
		file, fileName, actualSize, encKey = form.spool.File, form.fileName, form.size, wrapped
	} else {
		err := r.ParseMultipartForm(8 << 20)
		releaseBody()
		if r.MultipartForm != nil {
			// net/http only removes the temporary files of the request it created itself, and
			// requireAuth passes on a copy. Without this every upload above 8 MB stays in /tmp.
			defer r.MultipartForm.RemoveAll()
		}
		if err != nil {
			uploadFormError(w, err)
			return nil, false
		}
		part, header, err := r.FormFile("file")
		if err != nil {
			uploadFormError(w, errNoUploadFile)
			return nil, false
		}
		defer part.Close()
		// header.Size was measured while parsing the form (it is not client-supplied). Passing the bare
		// file lets local storage use copy_file_range(2) and lets S3 learn the object size, which it
		// needs for a Content-Length.
		file, fileName, actualSize = part, header.Filename, header.Size
	}

	user, err := s.currentUser(r)
	if err != nil || user == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return nil, false
	}
	username := user.Username

	if maxSize > 0 && actualSize > maxSize {
		logger.Action("User '%s' upload rejected: file '%s' (%s) exceeds maximum allowed size (%d MB)", username, fileName, logger.FormatBytes(actualSize), maxUploadMB)
		http.Error(w, "File exceeds maximum allowed size", http.StatusBadRequest)
		return nil, false
	}

	originalName, err := sanitizeFileName(fileName)
	if err != nil {
		http.Error(w, "Invalid file name", http.StatusBadRequest)
		return nil, false
	}
	customName := cleanDisplayText(r.FormValue("custom_name"))
	if len(customName) > maxCustomNameLen {
		http.Error(w, "Custom name too long", http.StatusBadRequest)
		return nil, false
	}
	link, err := linkOptionsFromForm(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil, false
	}
	urlPath := strings.TrimSpace(r.FormValue("url_path"))
	explicitURLPath := urlPath != ""
	if explicitURLPath {
		if err := validateURLPath(urlPath); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return nil, false
		}
	} else {
		name := originalName
		if customName != "" {
			name = customName
		}
		urlPath = s.defaultURLPath(name, link.RandomURL)
	}

	isPrivate := r.FormValue("is_private") == "on"
	statsEnabled := r.FormValue("stats_enabled") == "on"
	driveID := strings.TrimSpace(r.FormValue("drive_id"))
	if !s.validateDriveID(driveID) {
		http.Error(w, "Invalid storage drive", http.StatusBadRequest)
		return nil, false
	}

	f := &db.File{
		OriginalName: originalName,
		CustomName:   customName,
		URLPath:      urlPath,
		Size:         actualSize,
		IsPrivate:    isPrivate,
		StatsEnabled: statsEnabled,
		StoragePath:  storageKey,
		UserID:       user.ID,
		EncKey:       encKey,
	}
	if err := link.apply(r.Context(), f, time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil, false
	}

	st, actualDriveID, err := s.getUploadProvider(driveID)
	if err != nil {
		s.storageDriveError(w, user, err, http.StatusBadRequest)
		return nil, false
	}

	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	if ok, err := withinQuota(r.Context(), database, user, actualSize); err != nil {
		s.internalError(w, r, "Failed to check the storage quota", err)
		return nil, false
	} else if !ok {
		logger.Action("User '%s' upload rejected: quota exceeded for file '%s' (%s)", username, originalName, logger.FormatBytes(actualSize))
		http.Error(w, "Storage quota exceeded", http.StatusForbidden)
		return nil, false
	}

	if err := st.Save(r.Context(), storageKey, file); err != nil {
		s.internalError(w, r, "Failed to save file to storage", err)
		return nil, false
	}

	f.StorageType = actualDriveID
	if !s.recordUpload(w, r, database, st, user, f, explicitURLPath) {
		return nil, false
	}
	logger.Action("User '%s' uploaded file '%s' (size: %s, storage: %s, path: %s, private: %t)", username, originalName, logger.FormatBytes(actualSize), actualDriveID, storageKey, isPrivate)
	return f, true
}

func uploadFormError(w http.ResponseWriter, err error) {
	switch {
	case isMaxBytesError(err):
		http.Error(w, "File exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
	case errors.Is(err, errNoUploadFile):
		http.Error(w, "Failed to read file", http.StatusBadRequest)
	default:
		http.Error(w, "File exceeds maximum allowed size or invalid form", http.StatusBadRequest)
	}
}

// storageDriveError reports an unusable drive. Only admins see why: the reason can contain paths,
// endpoints and bucket names.
func (s *Server) storageDriveError(w http.ResponseWriter, user *db.User, err error, status int) {
	if user != nil && user.Role == "admin" {
		http.Error(w, fmt.Sprintf("Storage drive error: %v", err), status)
		return
	}
	logger.Error("Storage drive error: %v", err)
	http.Error(w, "Storage drive error: the drive is unavailable", status)
}

// withinQuota reports whether user may store size more bytes.
func withinQuota(ctx context.Context, database *sql.DB, user *db.User, size int64) (bool, error) {
	if user.StorageQuotaMB <= 0 {
		return true, nil
	}
	used, err := db.GetUserTotalStorage(ctx, database, user.ID)
	if err != nil {
		return false, err
	}
	return size <= int64(user.StorageQuotaMB)<<20-used, nil
}

// recordUpload adds a stored object to the database. The quota is checked again under a per-user lock,
// because uploads finishing at the same time would otherwise each see the others' space as free. On
// failure it removes the object, writes the response and returns false.
func (s *Server) recordUpload(w http.ResponseWriter, r *http.Request, database *sql.DB, st storage.Provider, user *db.User, f *db.File, explicitURLPath bool) bool {
	defer s.userLock(user.ID)()

	// The client may be gone already; the object must still not stay behind unrecorded.
	rollback := func() {
		if err := st.Delete(context.WithoutCancel(r.Context()), f.StoragePath); err != nil {
			logger.Error("Failed to remove object %s of a rejected upload: %v", f.StoragePath, err)
		}
	}
	ok, err := withinQuota(r.Context(), database, user, f.Size)
	if err == nil && !ok {
		rollback()
		logger.Action("User '%s' upload rejected: quota exceeded for file '%s' (%s)", user.Username, f.OriginalName, logger.FormatBytes(f.Size))
		http.Error(w, "Storage quota exceeded", http.StatusForbidden)
		return false
	}
	if err == nil {
		err = db.InsertFile(r.Context(), database, f)
		if isUniqueConstraintError(err) && !explicitURLPath {
			f.URLPath = appendRandomURLPathSuffix(f.URLPath)
			err = db.InsertFile(r.Context(), database, f)
		}
	}
	if err == nil {
		return true
	}
	rollback()
	if isUniqueConstraintError(err) {
		http.Error(w, "URL path already in use", http.StatusConflict)
		return false
	}
	s.internalError(w, r, "Failed to save file metadata to database", err)
	return false
}

func (s *Server) chunkUploadInitHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	var req struct {
		FileName     string `json:"file_name"`
		TotalSize    int64  `json:"total_size"`
		TotalChunks  int    `json:"total_chunks"`
		IsPrivate    bool   `json:"is_private"`
		StatsEnabled bool   `json:"stats_enabled"`
		CustomName   string `json:"custom_name"`
		URLPath      string `json:"url_path"`
		DriveID      string `json:"drive_id"`
		linkOptionsInput
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if isMaxBytesError(err) {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	// The client-supplied name is metadata only
	fileName, err := sanitizeFileName(req.FileName)
	if err != nil {
		http.Error(w, "Invalid file name", http.StatusBadRequest)
		return
	}
	req.FileName = fileName
	req.CustomName = cleanDisplayText(req.CustomName)
	if len(req.CustomName) > maxCustomNameLen {
		http.Error(w, "Custom name too long", http.StatusBadRequest)
		return
	}
	req.URLPath = strings.TrimSpace(req.URLPath)
	if req.URLPath != "" {
		if err := validateURLPath(req.URLPath); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.mu.RLock()
		initDB := s.db
		s.mu.RUnlock()
		if existing, err := db.GetFileByURL(r.Context(), initDB, req.URLPath); err == nil && existing != nil {
			http.Error(w, "URL path already in use", http.StatusConflict)
			return
		}
	}
	req.DriveID = strings.TrimSpace(req.DriveID)
	if !s.validateDriveID(req.DriveID) {
		http.Error(w, "Invalid storage drive", http.StatusBadRequest)
		return
	}

	if req.TotalSize <= 0 {
		http.Error(w, "Invalid total size", http.StatusBadRequest)
		return
	}
	if req.TotalChunks <= 0 || req.TotalChunks > maxTotalChunks {
		http.Error(w, "Invalid total chunks", http.StatusBadRequest)
		return
	}

	chunkSize := s.configuredChunkSizeBytes()
	if req.TotalSize > maxTotalChunks*chunkSize { // also keeps the sum below from overflowing
		http.Error(w, "File is too large for the configured chunk size", http.StatusBadRequest)
		return
	}
	expectedChunks := int((req.TotalSize + chunkSize - 1) / chunkSize)
	if expectedChunks < 1 {
		expectedChunks = 1
	}
	if req.TotalChunks != expectedChunks {
		http.Error(w, "Total chunks does not match total size and configured chunk size", http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	maxSize := int64(s.cfg.MaxUploadSizeMB) * 1024 * 1024
	maxUploadMB := s.cfg.MaxUploadSizeMB
	database := s.db
	s.mu.RUnlock()

	user, err := s.currentUser(r)
	if err != nil || user == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	username := user.Username
	if maxSize > 0 && req.TotalSize > maxSize {
		logger.Action("User '%s' chunked upload init rejected: file '%s' exceeds maximum allowed size (%d MB)", username, req.FileName, maxUploadMB)
		http.Error(w, "File exceeds maximum allowed size", http.StatusBadRequest)
		return
	}
	if ok, err := withinQuota(r.Context(), database, user, req.TotalSize); err != nil {
		s.internalError(w, r, "Failed to check the storage quota", err)
		return
	} else if !ok {
		logger.Action("User '%s' chunked upload init rejected: quota exceeded for file '%s' (%s)", username, req.FileName, logger.FormatBytes(req.TotalSize))
		http.Error(w, "Storage quota exceeded", http.StatusForbidden)
		return
	}

	now := time.Now()
	s.cleanupExpiredUploads(now)

	s.chunkMu.RLock()
	tooMany := s.activeUploadsLocked(user.ID) >= maxConcurrentUploadsPerUser
	s.chunkMu.RUnlock()
	if tooMany {
		http.Error(w, "Too many concurrent upload sessions", http.StatusTooManyRequests)
		return
	}

	// Checked now rather than after the whole file was sent.
	var linkCheck db.File
	if err := req.linkOptionsInput.apply(r.Context(), &linkCheck, now); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.LinkPassword = "" // only the hash is kept

	uploadID := newUploadID()
	storageKey := newStorageKey()

	st, actualDriveID, err := s.getUploadProvider(req.DriveID)
	if err != nil {
		s.storageDriveError(w, user, err, http.StatusBadRequest)
		return
	}
	req.DriveID = actualDriveID

	var encKey string
	var fileCipher *storage.FileCipher
	stagedTotal, stagedChunk := req.TotalSize, chunkSize
	if s.encryptionEnabled() {
		if fileCipher, encKey, err = newFileEncryption(storageKey); err != nil {
			s.internalError(w, r, "Failed to create a file encryption key", err)
			return
		}
		stagedTotal, stagedChunk = storage.EncryptedSize(req.TotalSize), storage.EncryptedSize(chunkSize)
	}
	staged, err := s.createStagedUpload(r.Context(), st, uploadID, storageKey, stagedTotal, stagedChunk)
	if err != nil {
		s.internalError(w, r, "Failed to initialize staged upload", err)
		return
	}
	if fileCipher != nil {
		staged = storage.NewEncryptedStagedUpload(staged, fileCipher)
	}

	upload := &ChunkUpload{
		ID:           uploadID,
		StorageKey:   storageKey,
		OriginalName: req.FileName,
		CustomName:   req.CustomName,
		URLPath:      req.URLPath,
		TotalSize:    req.TotalSize,
		TotalChunks:  req.TotalChunks,
		ChunkSize:    chunkSize,
		IsPrivate:    req.IsPrivate,
		StatsEnabled: req.StatsEnabled,
		DriveID:      req.DriveID,
		UserID:       user.ID,
		Received:     make([]bool, req.TotalChunks),
		ChunkSizes:   make([]int64, req.TotalChunks),
		CreatedAt:    now,
		Staged:       staged,
		EncKey:       encKey,
		Link:         req.linkOptionsInput,
		LinkPassword: linkCheck.LinkPasswordHash,
	}

	s.chunkMu.Lock()
	if tooMany = s.activeUploadsLocked(user.ID) >= maxConcurrentUploadsPerUser; !tooMany {
		s.chunkUploads[uploadID] = upload
	}
	s.chunkMu.Unlock()
	if tooMany {
		_ = staged.Abort(context.WithoutCancel(r.Context()))
		http.Error(w, "Too many concurrent upload sessions", http.StatusTooManyRequests)
		return
	}

	logger.Action("User '%s' initiated chunked upload for '%s' (size: %s, chunks: %d, upload_id: %s)", username, req.FileName, logger.FormatBytes(req.TotalSize), req.TotalChunks, uploadID)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"upload_id": uploadID,
	})
}

func (s *Server) activeUploadsLocked(userID int) int {
	n := 0
	for _, u := range s.chunkUploads {
		if u.UserID == userID {
			n++
		}
	}
	return n
}

func (s *Server) chunkUploadHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	currentUser, err := s.currentUser(r)
	if err != nil || currentUser == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	maxChunkBytes := s.configuredChunkSizeBytes()
	chunkBudget := transferBudget(maxChunkBytes)
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(chunkBudget))
	_ = rc.SetWriteDeadline(time.Now().Add(chunkBudget))

	r.Body = http.MaxBytesReader(w, r.Body, maxChunkBytes+(1<<20))
	defer bufferUploadBody(r)()
	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "Invalid multipart form", http.StatusBadRequest)
		return
	}

	var uploadID string
	chunkIndex := -1
	var chunkReader io.Reader

	if qID := r.URL.Query().Get("upload_id"); qID != "" {
		uploadID = qID
	}
	if qIdx := r.URL.Query().Get("chunk_index"); qIdx != "" {
		if idx, err := strconv.Atoi(qIdx); err == nil {
			chunkIndex = idx
		}
	}

	for {
		part, err := mr.NextPart()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if isMaxBytesError(err) {
				http.Error(w, "Chunk exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "Failed to read chunk", http.StatusBadRequest)
			return
		}

		formName := part.FormName()
		switch formName {
		case "upload_id":
			b, _ := io.ReadAll(io.LimitReader(part, 128))
			uploadID = strings.TrimSpace(string(b))
		case "chunk_index":
			b, _ := io.ReadAll(io.LimitReader(part, 32))
			if idx, parseErr := strconv.Atoi(strings.TrimSpace(string(b))); parseErr == nil {
				chunkIndex = idx
			}
		case "chunk":
			if uploadID != "" && chunkIndex >= 0 {
				chunkReader = part
				goto streamChunk
			}
			if chunkReader != nil {
				http.Error(w, "Only one chunk per request is allowed", http.StatusBadRequest)
				return
			}
			spooled, cleanup, err := spoolChunk(r.Context(), part)
			if err != nil {
				if isMaxBytesError(err) {
					http.Error(w, "Chunk exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
					return
				}
				http.Error(w, "Failed to read chunk", http.StatusBadRequest)
				return
			}
			defer cleanup()
			chunkReader = spooled
		default:
			_, _ = io.Copy(io.Discard, part)
		}
	}

streamChunk:
	if chunkReader == nil || uploadID == "" || chunkIndex < 0 {
		http.Error(w, "Invalid chunk submission or missing parameters", http.StatusBadRequest)
		return
	}

	s.chunkMu.RLock()
	upload, ok := s.chunkUploads[uploadID]
	s.chunkMu.RUnlock()

	if !ok || upload.UserID != currentUser.ID {
		_, _ = io.Copy(io.Discard, chunkReader)
		http.Error(w, "Upload session not found", http.StatusNotFound)
		return
	}

	if chunkIndex < 0 || chunkIndex >= upload.TotalChunks {
		_, _ = io.Copy(io.Discard, chunkReader)
		http.Error(w, "Chunk index out of bounds", http.StatusBadRequest)
		return
	}

	chunkLimit := upload.ChunkSize
	if chunkLimit <= 0 {
		chunkLimit = maxChunkBytes
	}

	upload.mu.Lock()
	if upload.Completing {
		upload.mu.Unlock()
		_, _ = io.Copy(io.Discard, chunkReader)
		http.Error(w, "Upload session not found", http.StatusNotFound)
		return
	}
	upload.mu.Unlock()

	offset := int64(chunkIndex) * upload.ChunkSize
	written, copyErr := upload.Staged.WriteChunk(r.Context(), chunkIndex, offset, chunkReader, chunkLimit)
	if copyErr != nil {
		if isMaxBytesError(copyErr) {
			http.Error(w, "Chunk exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Failed to write chunk to storage", http.StatusBadRequest)
		return
	}
	if written > chunkLimit {
		http.Error(w, "Chunk exceeds maximum configured chunk size", http.StatusBadRequest)
		return
	}

	upload.mu.Lock()
	defer upload.mu.Unlock()
	if upload.Completing {
		http.Error(w, "Upload session not found", http.StatusNotFound)
		return
	}
	// Chunks have fixed positions: a shorter one would leave a hole that a longer one could hide from
	// the check of the total size.
	if want := min(upload.ChunkSize, upload.TotalSize-offset); upload.ChunkSize > 0 && written != want {
		upload.BytesReceived -= upload.ChunkSizes[chunkIndex]
		upload.Received[chunkIndex] = false
		upload.ChunkSizes[chunkIndex] = 0
		http.Error(w, "Chunk does not have the expected size", http.StatusBadRequest)
		return
	}

	prevSize := upload.ChunkSizes[chunkIndex]
	newTotalReceived := upload.BytesReceived - prevSize + written
	if newTotalReceived > upload.TotalSize {
		upload.Received[chunkIndex] = false
		upload.ChunkSizes[chunkIndex] = 0
		upload.BytesReceived -= prevSize
		http.Error(w, "Uploaded chunks exceed declared total size", http.StatusBadRequest)
		return
	}

	upload.Received[chunkIndex] = true
	upload.ChunkSizes[chunkIndex] = written
	upload.BytesReceived = newTotalReceived

	logger.Debug("Received chunk %d/%d for upload_id %s", chunkIndex+1, upload.TotalChunks, uploadID)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

func (s *Server) chunkUploadCompleteHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	currentUser, err := s.currentUser(r)
	if err != nil || currentUser == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	var req struct {
		UploadID string `json:"upload_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if isMaxBytesError(err) {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	s.chunkMu.Lock()
	upload, ok := s.chunkUploads[req.UploadID]
	if !ok || upload.UserID != currentUser.ID {
		s.chunkMu.Unlock()
		http.Error(w, "Upload session not found", http.StatusNotFound)
		return
	}
	upload.mu.Lock()
	if upload.Completing {
		upload.mu.Unlock()
		s.chunkMu.Unlock()
		http.Error(w, "Upload session not found", http.StatusNotFound)
		return
	}
	for i, received := range upload.Received {
		if !received {
			upload.mu.Unlock()
			s.chunkMu.Unlock()
			http.Error(w, fmt.Sprintf("Missing chunk %d", i), http.StatusBadRequest)
			return
		}
	}

	upload.Completing = true
	delete(s.chunkUploads, req.UploadID)
	upload.mu.Unlock()
	s.chunkMu.Unlock()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(transferBudget(upload.TotalSize)))

	st, actualDriveID, err := s.getUploadProvider(upload.DriveID)
	if err != nil {
		if upload.Staged != nil {
			_ = upload.Staged.Abort(r.Context())
		}
		s.storageDriveError(w, currentUser, err, http.StatusInternalServerError)
		return
	}

	s.mu.RLock()
	maxSize := int64(s.cfg.MaxUploadSizeMB) * 1024 * 1024
	database := s.db
	s.mu.RUnlock()

	user := currentUser
	actualSize := upload.TotalSize

	if upload.BytesReceived != upload.TotalSize {
		if upload.Staged != nil {
			_ = upload.Staged.Abort(r.Context())
		}
		http.Error(w, "Assembled file size does not match declared total size", http.StatusBadRequest)
		return
	}

	if maxSize > 0 && actualSize > maxSize {
		if upload.Staged != nil {
			_ = upload.Staged.Abort(r.Context())
		}
		http.Error(w, "Assembled file exceeds maximum allowed size", http.StatusBadRequest)
		return
	}

	if ok, err := withinQuota(r.Context(), database, user, actualSize); err != nil || !ok {
		if upload.Staged != nil {
			_ = upload.Staged.Abort(r.Context())
		}
		if err != nil {
			s.internalError(w, r, "Failed to check the storage quota", err)
			return
		}
		logger.Action("User '%s' chunked upload complete rejected: quota exceeded for file '%s' (%s)", user.Username, upload.OriginalName, logger.FormatBytes(actualSize))
		http.Error(w, "Storage quota exceeded", http.StatusForbidden)
		return
	}

	urlPath := upload.URLPath
	explicitURLPath := urlPath != ""
	if !explicitURLPath {
		name := upload.OriginalName
		if upload.CustomName != "" {
			name = upload.CustomName
		}
		urlPath = s.defaultURLPath(name, upload.Link.RandomURL)
	}

	storageKey := upload.StorageKey
	f := &db.File{
		OriginalName: upload.OriginalName,
		CustomName:   upload.CustomName,
		URLPath:      urlPath,
		Size:         actualSize,
		IsPrivate:    upload.IsPrivate,
		StatsEnabled: upload.StatsEnabled,
		StorageType:  actualDriveID,
		StoragePath:  storageKey,
		UserID:       upload.UserID,
		EncKey:       upload.EncKey,

		LinkPasswordHash: upload.LinkPassword,
	}
	// Validated at init; the time until expiry counts from now, when the link starts to work.
	if err := upload.Link.apply(r.Context(), f, time.Now()); err != nil {
		_ = upload.Staged.Abort(r.Context())
		s.internalError(w, r, "Failed to apply link settings", err)
		return
	}
	if err := upload.Staged.Commit(r.Context(), storageKey, actualSize); err != nil {
		s.internalError(w, r, "Failed to commit file to storage", err)
		return
	}
	if !s.recordUpload(w, r, database, st, user, f, explicitURLPath) {
		return
	}
	logger.Action("User '%s' completed chunked upload for '%s' (size: %s, storage: %s, path: %s, upload_id: %s)", user.Username, upload.OriginalName, logger.FormatBytes(actualSize), actualDriveID, storageKey, req.UploadID)
	w.Header().Set("Content-Type", "application/json")
	res := map[string]any{"success": true}
	if stored, err := s.storedFile(r.Context(), f); err == nil {
		res["file"] = s.apiFileFrom(r, stored)
	}
	json.NewEncoder(w).Encode(res)
}

func (s *Server) cleanupExpiredUploads(now time.Time) {
	var expiredUploads []*ChunkUpload
	s.chunkMu.Lock()
	for id, u := range s.chunkUploads {
		if now.Sub(u.CreatedAt) > chunkUploadTTL {
			u.mu.Lock()
			if !u.Completing {
				u.Completing = true
				delete(s.chunkUploads, id)
				expiredUploads = append(expiredUploads, u)
			}
			u.mu.Unlock()
		}
	}
	s.chunkMu.Unlock()
	for _, u := range expiredUploads {
		if u.Staged != nil {
			_ = u.Staged.Abort(context.Background())
		}
		_ = removeChunkUploadDir(u.ID)
	}
	s.totpTempStore.Sweep(now)
	s.webAuthnTempStore.Sweep(now)
	s.login2FAStore.Sweep(now)
	s.recoveryCodeStore.Sweep(now)
}

func (s *Server) runBackgroundJanitor() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	stale := time.NewTicker(time.Hour)
	defer stale.Stop()
	s.removeStaleUploads()
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			s.cleanupExpiredUploads(now)
			s.deleteExpiredFiles(context.Background(), now)
		case <-stale.C:
			s.removeStaleUploads()
		}
	}
}
