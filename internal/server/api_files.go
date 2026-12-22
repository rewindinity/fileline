package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"fileline/internal/db"
)

const (
	apiFilesDefaultLimit = 50
	apiFilesMaxLimit     = 200
)

// apiFile is a file as the API shows it.
type apiFile struct {
	ID             int        `json:"id"`
	Name           string     `json:"name"`
	OriginalName   string     `json:"original_name"`
	CustomName     string     `json:"custom_name"`
	URL            string     `json:"url"`
	URLPath        string     `json:"url_path"`
	Size           int64      `json:"size"`
	UploadedAt     time.Time  `json:"uploaded_at"`
	IsPrivate      bool       `json:"is_private"`
	StatsEnabled   bool       `json:"stats_enabled"`
	HasPassword    bool       `json:"has_password"`
	ExpiresAt      *time.Time `json:"expires_at"`
	MaxDownloads   int        `json:"max_downloads"`
	DownloadCount  int        `json:"download_count"`
	DeleteOnExpiry bool       `json:"delete_on_expiry"`
}

func (s *Server) apiFileFrom(r *http.Request, f *db.File) apiFile {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	return apiFile{
		ID: f.ID, Name: f.DisplayName(), OriginalName: f.OriginalName, CustomName: f.CustomName,
		URL: requestBaseURL(r, cfg) + "/f/" + url.PathEscape(f.URLPath), URLPath: f.URLPath,
		Size: f.Size, UploadedAt: f.UploadedAt.UTC(), IsPrivate: f.IsPrivate, StatsEnabled: f.StatsEnabled,
		HasPassword: f.HasLinkPassword(), ExpiresAt: f.ExpiryTime(), MaxDownloads: f.MaxDownloads,
		DownloadCount: f.DownloadCount, DeleteOnExpiry: f.DeleteOnExpiry,
	}
}

// storedFile returns a file that was just recorded, including the values the database added.
func (s *Server) storedFile(ctx context.Context, f *db.File) (*db.File, error) {
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	return db.GetFileByURL(ctx, database, f.URLPath)
}

// apiFilesHandler serves /api/files.
func (s *Server) apiFilesHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.apiAuth(scopeRead, s.apiListFiles)(w, r)
	case http.MethodPost:
		s.apiAuth(scopeUpload, s.apiUploadFile)(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// apiFileHandler serves /api/files/{id}.
func (s *Server) apiFileHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.apiAuth(scopeRead, s.apiGetFile)(w, r)
	case http.MethodPatch:
		s.apiAuth(scopeManage, s.apiEditFile)(w, r)
	case http.MethodDelete:
		s.apiAuth(scopeManage, s.apiDeleteFile)(w, r)
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) apiListFiles(w http.ResponseWriter, r *http.Request, user *db.User) {
	q := r.URL.Query()
	opts := db.FilePageOpts{UserID: user.ID, Limit: apiFilesDefaultLimit, Search: strings.TrimSpace(q.Get("q"))}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > apiFilesMaxLimit {
			http.Error(w, "Invalid limit", http.StatusBadRequest)
			return
		}
		opts.Limit = n
	}
	if v := q.Get("cursor"); v != "" {
		ts, id, err := db.DecodeCursor(v)
		if err != nil {
			http.Error(w, "Invalid cursor", http.StatusBadRequest)
			return
		}
		opts.CursorTS, opts.CursorID = &ts, id
	}
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	page, err := db.GetFilesPage(r.Context(), database, opts)
	if err != nil {
		s.internalError(w, r, "Failed to load files from database", err)
		return
	}
	res := struct {
		Files      []apiFile `json:"files"`
		NextCursor string    `json:"next_cursor"`
	}{Files: make([]apiFile, 0, len(page.Files))}
	for _, f := range page.Files {
		res.Files = append(res.Files, s.apiFileFrom(r, f))
	}
	if page.HasNext {
		res.NextCursor = page.NextCursor
	}
	respondJSON(w, http.StatusOK, res)
}

func (s *Server) apiUploadFile(w http.ResponseWriter, r *http.Request, _ *db.User) {
	f, ok := s.receiveUpload(w, r)
	if !ok {
		return
	}
	stored, err := s.storedFile(r.Context(), f)
	if err != nil {
		s.internalError(w, r, "Failed to load an uploaded file", err)
		return
	}
	res := s.apiFileFrom(r, stored)
	w.Header().Set("Location", "/api/files/"+strconv.Itoa(res.ID))
	respondJSON(w, http.StatusCreated, res)
}

// apiFileFor returns the file named in the URL if user may manage it. If not, it has written the response.
func (s *Server) apiFileFor(w http.ResponseWriter, r *http.Request, user *db.User) (*db.File, *sql.DB) {
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		http.Error(w, "Invalid ID", http.StatusBadRequest)
		return nil, nil
	}
	f, err := db.GetFileByID(r.Context(), database, id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.internalError(w, r, "Failed to load a file from the database", err)
		return nil, nil
	}
	if err != nil || !canManageFile(user, f) {
		http.Error(w, "File not found", http.StatusNotFound)
		return nil, nil
	}
	return f, database
}

func (s *Server) apiGetFile(w http.ResponseWriter, r *http.Request, user *db.User) {
	if f, _ := s.apiFileFor(w, r, user); f != nil {
		respondJSON(w, http.StatusOK, s.apiFileFrom(r, f))
	}
}

func (s *Server) apiDeleteFile(w http.ResponseWriter, r *http.Request, user *db.User) {
	f, database := s.apiFileFor(w, r, user)
	if f == nil {
		return
	}
	if err := s.removeFile(r.Context(), database, f, user.Username); err != nil {
		s.internalError(w, r, "Failed to delete file", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiEditFile(w http.ResponseWriter, r *http.Request, user *db.User) {
	f, database := s.apiFileFor(w, r, user)
	if f == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONOrFormBodyBytes)
	var req struct {
		CustomName         *string `json:"custom_name"`
		URLPath            *string `json:"url_path"`
		IsPrivate          *bool   `json:"is_private"`
		StatsEnabled       *bool   `json:"stats_enabled"`
		RemoveLinkPassword bool    `json:"remove_link_password"`
		ResetDownloads     bool    `json:"reset_downloads"`
		ResetStats         bool    `json:"reset_stats"`
		linkOptionsInput
	}
	// A misspelled field must not look like a change that worked, for example is_privat.
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if isMaxBytesError(err) {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Invalid request: "+err.Error(), http.StatusBadRequest)
		return
	}

	updated := *f
	change := fileChange{resetStats: req.ResetStats, resetDownloads: req.ResetDownloads, explicitURLPath: true}
	if req.CustomName != nil {
		updated.CustomName = cleanDisplayText(*req.CustomName)
	}
	if req.URLPath != nil {
		updated.URLPath = strings.TrimSpace(*req.URLPath)
	}
	if updated.URLPath == "" || (req.URLPath == nil && req.RandomURL != nil && *req.RandomURL) {
		change.explicitURLPath = false
		updated.URLPath = s.defaultURLPath(f.OriginalName, req.RandomURL)
	}
	if req.IsPrivate != nil {
		updated.IsPrivate = *req.IsPrivate
	}
	if req.StatsEnabled != nil {
		updated.StatsEnabled = *req.StatsEnabled
	}
	err := validateFileNames(f, &updated)
	if err == nil {
		err = req.linkOptionsInput.apply(r.Context(), &updated, time.Now())
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.RemoveLinkPassword {
		updated.LinkPasswordHash = ""
	}

	switch err := s.saveFile(r.Context(), database, user.Username, f, &updated, change); {
	case errors.Is(err, errURLPathTaken):
		http.Error(w, err.Error(), http.StatusConflict)
		return
	case errors.Is(err, sql.ErrNoRows):
		http.Error(w, "File not found", http.StatusNotFound)
		return
	case err != nil:
		s.internalError(w, r, "Failed to update file in database", err)
		return
	}
	if f, _ = s.apiFileFor(w, r, user); f != nil {
		respondJSON(w, http.StatusOK, s.apiFileFrom(r, f))
	}
}
