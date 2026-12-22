package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fileline/internal/config"
	"fileline/internal/db"
	"fileline/internal/logger"
	"fileline/internal/storage"
	"fileline/internal/translations"
	"fileline/web"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Server represents the HTTP server for the application.
type Server struct {
	httpServer *http.Server
	db         *sql.DB
	cfg        *config.Config
	configPath string
	// Storage
	storage         storage.Provider            // Default legacy provider
	storageDrives   map[string]storage.Provider // Configured drives
	driveInitErrors map[string]error            // Errors during drive initialization
	mu              sync.RWMutex
	setupMu       sync.Mutex
	configured    atomic.Bool
	setupToken    string
	tmpls         map[string]*template.Template
	staticCache   map[string]*cachedStaticAsset
	guestPages    guestPageCache
	webAuthn      *webauthn.WebAuthn
	cop           *http.CrossOriginProtection
	// Temporary session stores (bounded with TTL and oldest-first eviction)
	totpTempStore     ttlStore[string, string]               // username -> string (secret)
	webAuthnTempStore ttlStore[string, webauthn.SessionData] // sessionID -> webauthn.SessionData
	login2FAStore     ttlStore[string, any]                  // sessionID -> *twoFASession (or string in legacy tests)
	login2FAMu        sync.Mutex
	quotaLocks        [64]sync.Mutex           // serialize quota check and insert per user
	recoveryCodeStore ttlStore[string, string] // username -> string (newly generated recovery code to display)
	authLimiter       *authRateLimiter
	chunkMu           sync.RWMutex
	chunkUploads      map[string]*ChunkUpload
	reads             chan db.ReadEvent
	readsFlushCh      chan chan struct{}
	droppedReads      atomic.Int64
	readsWg           sync.WaitGroup
	dataKeyMu         sync.Mutex // held while the data key is being changed
	stopOnce          sync.Once
	stopCh            chan struct{}
}

const (
	readEventsBufferSize = 4096
	readBatchMaxEvents   = 500
	readBatchFlushWindow = 10 * time.Millisecond
)

// New creates a new Server instance and configures its dependencies and routes.
func New(cfg *config.Config, database *sql.DB) *Server {
	if cfg != nil {
		logger.SetDebug(cfg.Debug)
		if !config.IsValidJWTKey(cfg.JWTKey) {
			if key, err := config.GenerateJWTKey(); err == nil {
				cfg.JWTKey = key
			}
		}
		if cfg.ChunksDir != "" {
			SetChunkBaseDir(cfg.ChunksDir)
		}
	}
	s := &Server{
		db:                database,
		cfg:               cfg,
		totpTempStore:     newTTLStore[string, string](totpSetupSessionTTL, defaultTTLStoreMaxEntries),
		webAuthnTempStore: newTTLStore[string, webauthn.SessionData](webAuthnSessionTTL, defaultTTLStoreMaxEntries),
		login2FAStore:     newTTLStore[string, any](twoFASessionTTL, defaultTTLStoreMaxEntries),
		recoveryCodeStore: newTTLStore[string, string](recoveryDisplayTTL, defaultTTLStoreMaxEntries),
		authLimiter:       newAuthRateLimiter(),
		chunkUploads:      make(map[string]*ChunkUpload),
		reads:             make(chan db.ReadEvent, readEventsBufferSize),
		readsFlushCh:      make(chan chan struct{}, 16),
		stopCh:            make(chan struct{}),
	}
	s.readsWg.Add(1)
	go s.runReadBatchWriter()
	if database != nil {
		if hasAdmin, err := db.HasAdmin(context.Background(), database); err == nil && hasAdmin {
			s.configured.Store(true)
		}
	}
	// Parse templates safely for each page to avoid block overwriting
	s.tmpls = make(map[string]*template.Template)
	funcs := template.FuncMap{
		"FormatSize": func(b int64) string {
			return logger.FormatBytes(b)
		},
		"StorageQuotaBytes": func(quotaMB int) int64 {
			return int64(quotaMB) * 1024 * 1024
		},
		"FormatPercent": func(p float64) string {
			return fmt.Sprintf("%.1f%%", p)
		},
		"FormatPercentRaw": func(p float64) string {
			return fmt.Sprintf("%.1f", p)
		},
		"FormatTime": func(t *time.Time) string {
			if t == nil {
				return ""
			}
			return t.Format("Jan 02, 2006 15:04")
		},
		"T": func(lang, key string) string {
			return translations.GetString(lang, key)
		},
	}
	pages := []string{
		"setup.html", "login.html", "login_2fa.html", "reset_password.html", "dashboard.html", "404.html", "gate.html", "edit_file.html", "files.html", "settings.html",
		"settings_appearance.html", "settings_embed.html", "settings_account.html", "settings_storage.html", "settings_subusers.html",
	}
	tmplFS := web.Templates()
	for _, page := range pages {
		t := template.New("base.html").Funcs(funcs)
		t, err := t.ParseFS(tmplFS, "base.html", "link_options.html", page)
		if err != nil {
			logger.Error("Failed to parse template %s: %v", page, err)
		} else {
			s.tmpls[page] = t
		}
	}
	if tEmbed, err := template.New("embed_file.html").Funcs(funcs).ParseFS(tmplFS, "embed_file.html"); err != nil {
		logger.Error("Failed to parse template embed_file.html: %v", err)
	} else {
		s.tmpls["embed_file.html"] = tEmbed
	}

	// Initialize storage if configured
	var st storage.Provider
	if cfg.StorageType != "" {
		st, _ = storage.NewProvider(context.Background(), cfg)
	}
	s.storage = st
	s.initDrives(context.Background())
	// Initialize WebAuthn (passkeys) from the public domain / reverse proxy settings
	s.cop = http.NewCrossOriginProtection()
	s.reloadWebAuthnLocked()

	s.initStaticCache()
	go s.runBackgroundJanitor()

	s.httpServer = &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		// The default 1 MiB windows cap a single HTTP/2 upload at ~10 MB/s on a 100 ms link.
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerStream:     4 << 20,
			MaxReceiveBufferPerConnection: 8 << 20,
		},
	}
	return s
}

const (
	transferMinBandwidthBytesPerSec = 256 << 10 // 256 KiB/s conservative floor for deadline sizing
	minTransferDeadline             = 60 * time.Second
	maxTransferDeadline             = 6 * time.Hour
	transferProgressBatchBytes      = 4 << 20 // extend deadline every 4 MiB transferred
	transferBufferBytes             = 128 << 10
	minSendfileBytes                = 64 << 10 // below this one buffered write beats the extra syscalls
)

// transferBufPool holds copy buffers for downloads that cannot use sendfile.
var transferBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, transferBufferBytes)
		return &b
	},
}

// transferBudget returns a bounded transfer duration for a payload of sizeBytes
// assuming at least transferMinBandwidthBytesPerSec throughput, clamped between
// minTransferDeadline (60s) and maxTransferDeadline (6h).
func transferBudget(sizeBytes int64) time.Duration {
	if sizeBytes <= 0 {
		return minTransferDeadline
	}
	secs := (sizeBytes + transferMinBandwidthBytesPerSec - 1) / transferMinBandwidthBytesPerSec
	d := time.Duration(secs) * time.Second
	if d < minTransferDeadline {
		return minTransferDeadline
	}
	if d > maxTransferDeadline {
		return maxTransferDeadline
	}
	return d
}

// deadlineExtendingResponseWriter wraps an http.ResponseWriter and extends the
// underlying connection's write deadline on forward progress so that large
// transfers on slow-but-active links are not cut off by the server's default WriteTimeout,
// while stalled connections still time out.
type deadlineExtendingResponseWriter struct {
	http.ResponseWriter
	rc          *http.ResponseController
	stepTimeout time.Duration
	sinceExtend int64
	plainHTTP1  bool
}

func newDeadlineExtendingResponseWriter(w http.ResponseWriter, r *http.Request, initialBudget time.Duration) *deadlineExtendingResponseWriter {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(initialBudget))
	return &deadlineExtendingResponseWriter{
		ResponseWriter: w,
		rc:             rc,
		stepTimeout:    minTransferDeadline,
		plainHTTP1:     r != nil && r.TLS == nil && r.ProtoMajor == 1,
	}
}

func (dw *deadlineExtendingResponseWriter) progress(n int64) {
	dw.sinceExtend += n
	if dw.sinceExtend >= transferProgressBatchBytes {
		dw.sinceExtend = 0
		_ = dw.rc.SetWriteDeadline(time.Now().Add(dw.stepTimeout))
	}
}

// ReadFrom keeps sendfile(2) reachable for http.ServeContent: a plain wrapper would hide the
// connection's io.ReaderFrom and force every byte through user space. Files are handed to the kernel
// in transferProgressBatchBytes steps so the write deadline still follows forward progress. Everything
// else (TLS, HTTP/2, S3 bodies, small files) is copied through a pooled buffer.
func (dw *deadlineExtendingResponseWriter) ReadFrom(src io.Reader) (int64, error) {
	lr, limited := src.(*io.LimitedReader)
	rf, canReadFrom := dw.ResponseWriter.(io.ReaderFrom)
	if !limited || !canReadFrom || !dw.plainHTTP1 || lr.N < minSendfileBytes {
		return dw.copyBuffered(src)
	}
	if _, isFile := lr.R.(*os.File); !isFile {
		return dw.copyBuffered(src)
	}

	var total int64
	for lr.N > 0 {
		// net.sendFile unwraps exactly one LimitedReader, so build a fresh one around the file.
		step := &io.LimitedReader{R: lr.R, N: min(lr.N, transferProgressBatchBytes)}
		want := step.N
		n, err := rf.ReadFrom(step)
		total += n
		lr.N -= n
		dw.progress(n)
		if err != nil || n < want {
			return total, err
		}
	}
	return total, nil
}

func (dw *deadlineExtendingResponseWriter) copyBuffered(src io.Reader) (int64, error) {
	buf := transferBufPool.Get().(*[]byte)
	defer transferBufPool.Put(buf)
	// Hide ReadFrom/WriteTo so io.CopyBuffer really uses buf instead of recursing.
	return io.CopyBuffer(struct{ io.Writer }{dw}, struct{ io.Reader }{src}, *buf)
}

func (dw *deadlineExtendingResponseWriter) Write(p []byte) (int, error) {
	n, err := dw.ResponseWriter.Write(p)
	dw.progress(int64(n))
	return n, err
}

func (dw *deadlineExtendingResponseWriter) Flush() {
	if f, ok := dw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (dw *deadlineExtendingResponseWriter) Unwrap() http.ResponseWriter {
	return dw.ResponseWriter
}

// routes registers all HTTP handlers and returns the configured ServeMux.
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	// Base & System routes
	mux.HandleFunc("/health", s.healthHandler)
	mux.HandleFunc("/robots.txt", s.robotsTxtHandler)
	mux.HandleFunc("/oembed", s.oembedHandler)
	mux.Handle("/static/", http.StripPrefix("/static/", http.HandlerFunc(s.staticHandler)))
	mux.HandleFunc("/logo", s.logoHandler)
	mux.HandleFunc("/favicon.ico", s.logoHandler)
	// Authentication & Onboarding routes (auth.go)
	mux.HandleFunc("/setup", s.setupHandler)
	mux.HandleFunc("/login", s.loginHandler)
	mux.HandleFunc("/login/2fa", s.login2FAHandler)
	mux.HandleFunc("/reset-password", s.resetPasswordHandler)
	mux.HandleFunc("/forgot-password", s.resetPasswordHandler)
	mux.HandleFunc("/logout", s.logoutHandler)
	mux.HandleFunc("/webauthn/login/begin", s.webAuthnLoginBegin)
	mux.HandleFunc("/webauthn/login/finish", s.webAuthnLoginFinish)
	// File delivery & Management routes (files.go)
	mux.HandleFunc("/f/", s.serveFileHandler)
	mux.HandleFunc("/files", s.requireAuth(s.filesHandler))
	mux.HandleFunc("/edit", s.requireAuth(s.editFileHandler))
	mux.HandleFunc("/delete", s.requireAuth(s.deleteHandler))
	mux.HandleFunc("/api/files/stats", s.allowToken(scopeRead, s.requireAuth(s.fileStatsAPIHandler)))
	// JSON file API for scripts, with API tokens (api_files.go, tokens.go)
	mux.HandleFunc("/api/files", s.apiFilesHandler)
	mux.HandleFunc("/api/files/{id}", s.apiFileHandler)
	mux.HandleFunc("/api/admin/storage/scan", s.requireAuth(s.adminScanStorageHandler))
	mux.HandleFunc("/api/admin/storage/import", s.requireAuth(s.adminImportStorageHandler))
	mux.HandleFunc("/api/admin/storage/test_s3", s.requireAuth(s.adminTestS3Handler))
	// File Upload routes (upload.go)
	mux.HandleFunc("/upload", s.requireAuth(s.uploadHandler))
	mux.HandleFunc("/api/upload/init", s.allowToken(scopeUpload, s.requireAuth(s.chunkUploadInitHandler)))
	mux.HandleFunc("/api/upload/chunk", s.allowToken(scopeUpload, s.requireAuth(s.chunkUploadHandler)))
	mux.HandleFunc("/api/upload/complete", s.allowToken(scopeUpload, s.requireAuth(s.chunkUploadCompleteHandler)))
	// Settings & User Administration routes (settings.go)
	mux.HandleFunc("/settings", s.requireAuth(s.settingsHandler))
	mux.HandleFunc("/settings/action/", s.requireAuth(s.settingsActionHandler))
	mux.HandleFunc("/settings/appearance", s.requireAuth(s.settingsAppearanceHandler))
	mux.HandleFunc("/settings/appearance/remove_logo", s.requireAuth(s.settingsRemoveLogoHandler))
	mux.HandleFunc("/settings/embed", s.requireAuth(s.settingsEmbedHandler))
	mux.HandleFunc("/settings/storage", s.requireAuth(s.settingsStorageHandler))
	mux.HandleFunc("/settings/subusers", s.requireAuth(s.settingsSubusersHandler))
	mux.HandleFunc("/settings/users/add", s.requireAuth(s.addUserHandler))
	mux.HandleFunc("/settings/users/delete", s.requireAuth(s.deleteUserHandler))
	mux.HandleFunc("/settings/users/quota", s.requireAuth(s.editUserQuotaHandler))
	// Account Security routes - 2FA, WebAuthn passkeys & Recovery Code (security.go)
	mux.HandleFunc("/settings/account", s.requireAuth(s.settingsAccountHandler))
	mux.HandleFunc("/settings/password", s.requireAuth(s.settingsPasswordHandler))
	mux.HandleFunc("/settings/2fa/generate", s.requireAuth(s.totpGenerateHandler))
	mux.HandleFunc("/settings/2fa/verify", s.requireAuth(s.totpVerifyHandler))
	mux.HandleFunc("/settings/2fa/disable", s.requireAuth(s.totpDisableHandler))
	mux.HandleFunc("/settings/tokens/create", s.requireAuth(s.createTokenHandler))
	mux.HandleFunc("/settings/tokens/delete", s.requireAuth(s.deleteTokenHandler))
	mux.HandleFunc("/settings/data_key", s.requireAuth(s.changeDataKeyHandler))
	mux.HandleFunc("/settings/recovery/generate", s.requireAuth(s.recoveryGenerateHandler))
	mux.HandleFunc("/settings/recovery/ack", s.requireAuth(s.recoveryAckHandler))
	mux.HandleFunc("/webauthn/register/begin", s.requireAuth(s.webAuthnRegisterBegin))
	mux.HandleFunc("/webauthn/register/finish", s.requireAuth(s.webAuthnRegisterFinish))
	mux.HandleFunc("/settings/webauthn/rename", s.requireAuth(s.webAuthnRenameHandler))
	mux.HandleFunc("/settings/webauthn/delete", s.requireAuth(s.webAuthnDeleteHandler))
	// Main Dashboard route (render.go)
	mux.HandleFunc("/", s.dashboardHandler)

	cop := s.cop
	if cop == nil {
		cop = http.NewCrossOriginProtection()
		s.cop = cop
	}
	s.mu.RLock()
	if s.cfg != nil && s.cfg.Domain != "" {
		_ = cop.AddTrustedOrigin(publicOrigin(s.cfg))
	}
	s.mu.RUnlock()

	return s.recoveryMiddleware(s.loggingMiddleware(s.securityHeadersMiddleware(s.indexingProtectionMiddleware(s.requestBodyLimitMiddleware(cop.Handler(mux))))))
}

const defaultAppCSP = "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; media-src 'self'; font-src 'self' data:"

// securityHeadersMiddleware applies standard security headers (CSP, X-Frame-Options, nosniff, HSTS, Referrer-Policy, Permissions-Policy, COOP) to all responses.
func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		hsts := s.cfg != nil && (s.cfg.SSL || s.cfg.ReverseProxy)
		s.mu.RUnlock()

		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Content-Security-Policy", defaultAppCSP)
		// Pages and API answers contain private data; handlers of public content set their own value.
		h.Set("Cache-Control", "no-store")
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// requestBodyLimitMiddleware applies a 1 MB default request body limit to all routes that are not file/chunk upload routes
func (s *Server) requestBodyLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.URL.Path != "/upload" && r.URL.Path != "/api/upload/chunk" && (r.URL.Path != "/api/files" || r.Method != http.MethodPost) && r.URL.Path != "/settings/action/appearance" {
			r.Body = http.MaxBytesReader(w, r.Body, defaultMaxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// SetConfigPath configures the target file path used when persisting configuration
func (s *Server) SetConfigPath(p string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.configPath = strings.TrimSpace(p)
}

func (s *Server) configPathLocked() string {
	if s.configPath != "" {
		return s.configPath
	}
	return "config.json"
}

// ConfigPath returns the current path to the configuration file, defaulting to "config.json"
func (s *Server) ConfigPath() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.configPathLocked()
}

// saveConfigLocked saves configuration without acquiring s.mu
func (s *Server) saveConfigLocked() error {
	cfg := s.cfg
	p := s.configPathLocked()
	return cfg.Save(p)
}

func isPermissionDenied(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "permission denied")
}

func isPrivateOrLocalHost(host string) bool {
	h := host
	if strings.Contains(h, ":") {
		if splitHost, _, err := net.SplitHostPort(h); err == nil {
			h = splitHost
		}
	}
	h = strings.TrimSpace(strings.ToLower(h))
	if h == "" || h == "localhost" || h == "127.0.0.1" || h == "0.0.0.0" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified()
	}
	return false
}

// serverTLSConfig is used when FileLine terminates TLS itself. CurvePreferences stays unset on purpose:
// Go's defaults then offer the hybrid post-quantum key exchanges (X25519MLKEM768 and others) to clients
// that support them and X25519 or P-256 to the rest. Listing curves here would turn that off.
func serverTLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

// Start begins listening for HTTP requests.
func (s *Server) Start() error {
	if s.cfg.ReverseProxy && len(s.cfg.TrustedProxies) == 0 {
		logger.Warn("reverse_proxy is on but trusted_proxies is empty: every visitor seems to come from the proxy's address, so one person's failed logins can block everyone. Set trusted_proxies to the proxy's address.")
	}
	if s.cfg.SSL {
		if s.cfg.SSLCertPath == "" || s.cfg.SSLKeyPath == "" {
			return fmt.Errorf("SSL is enabled but cert or key path is missing")
		}
		s.httpServer.TLSConfig = serverTLSConfig()
		logger.Info("Server listening on https://localhost:%d", s.cfg.Port)
		err := s.httpServer.ListenAndServeTLS(s.cfg.SSLCertPath, s.cfg.SSLKeyPath)
		if err != nil && isPermissionDenied(err) && s.cfg.Port < 1024 {
			logger.Error("Permission denied listening on privileged port %d. To allow non-root listening on ports < 1024:\n"+
				" - In Docker: add 'cap_add: [NET_BIND_SERVICE]' in docker-compose.yml\n"+
				" - On Linux: run 'sudo setcap cap_net_bind_service=+ep <binary>'\n"+
				" - Or map port on host to an unprivileged container port (e.g. 8080)", s.cfg.Port)
		}
		return err
	}
	if !s.cfg.ReverseProxy && !s.cfg.AllowInsecureHTTP && !s.cfg.Debug && !isPrivateOrLocalHost(s.cfg.Domain) && s.isConfigured() {
		return fmt.Errorf("refusing to serve HTTP without TLS on public domain %q; configure SSL, ReverseProxy, or the development-only AllowInsecureHTTP option", s.cfg.Domain)
	}
	logger.Info("Server listening on http://localhost:%d", s.cfg.Port)
	err := s.httpServer.ListenAndServe()
	if err != nil && isPermissionDenied(err) && s.cfg.Port < 1024 {
		logger.Error("Permission denied listening on privileged port %d. To allow non-root listening on ports < 1024:\n"+
			" - In Docker: add 'cap_add: [NET_BIND_SERVICE]' in docker-compose.yml\n"+
			" - On Linux: run 'sudo setcap cap_net_bind_service=+ep <binary>'\n"+
			" - Or map port on host to an unprivileged container port (e.g. 8080)", s.cfg.Port)
	}
	return err
}

// Shutdown gracefully shuts down the server and drains buffered read statistics.
func (s *Server) Shutdown(ctx context.Context) error {
	var err error
	if s.httpServer != nil {
		err = s.httpServer.Shutdown(ctx)
	}
	if s.stopCh != nil {
		s.stopOnce.Do(func() { close(s.stopCh) })
	}
	s.readsWg.Wait()
	return err
}

// recordRead enqueues a file read event without blocking the HTTP handler.
// If the bounded buffer is full, the event is dropped and counted in droppedReads.
func (s *Server) recordRead(ev db.ReadEvent) {
	if s.reads == nil {
		s.mu.RLock()
		database := s.db
		s.mu.RUnlock()
		if database != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = db.RecordFileRead(ctx, database, ev.FileID, ev.DeviceType)
		}
		return
	}
	select {
	case s.reads <- ev:
	default:
		s.droppedReads.Add(1)
	}
}

// DroppedReads returns the number of file read events dropped due to a full buffer.
func (s *Server) DroppedReads() int64 {
	return s.droppedReads.Load()
}

// FlushReads forces the background read-stats writer to flush all currently queued events.
func (s *Server) FlushReads(ctx context.Context) {
	if s.readsFlushCh == nil {
		return
	}
	done := make(chan struct{})
	select {
	case s.readsFlushCh <- done:
	case <-s.stopCh:
		return
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-s.stopCh:
	case <-ctx.Done():
	}
}

func (s *Server) runReadBatchWriter() {
	defer s.readsWg.Done()
	// Armed when a batch gets its first event, so an idle server does not wake up at all.
	timer := time.NewTimer(readBatchFlushWindow)
	timer.Stop()
	defer timer.Stop()

	batch := make([]db.ReadEvent, 0, readBatchMaxEvents)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		s.mu.RLock()
		database := s.db
		s.mu.RUnlock()
		if database != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := db.RecordFileReadsBatch(ctx, database, batch); err != nil {
				logger.Error("Failed to flush %d file read event(s): %v", len(batch), err)
			}
			cancel()
		}
		batch = batch[:0]
	}
	drainChannel := func() {
		for {
			select {
			case ev := <-s.reads:
				batch = append(batch, ev)
				if len(batch) >= readBatchMaxEvents {
					flush()
				}
			default:
				flush()
				return
			}
		}
	}

	for {
		select {
		case <-s.stopCh:
			drainChannel()
			for {
				select {
				case done := <-s.readsFlushCh:
					close(done)
				default:
					return
				}
			}
		case ev := <-s.reads:
			batch = append(batch, ev)
			if len(batch) == 1 {
				timer.Reset(readBatchFlushWindow)
			}
			if len(batch) >= readBatchMaxEvents {
				flush()
				timer.Stop()
			}
		case <-timer.C:
			flush()
		case done := <-s.readsFlushCh:
			drainChannel()
			close(done)
		}
	}
}

func (s *Server) limiter() *authRateLimiter {
	s.mu.RLock()
	l := s.authLimiter
	s.mu.RUnlock()
	if l != nil {
		return l
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.authLimiter == nil {
		s.authLimiter = newAuthRateLimiter()
	}
	return s.authLimiter
}

// CheckConfigured returns whether an admin account exists in the database
func (s *Server) CheckConfigured(ctx context.Context) (bool, error) {
	if s.configured.Load() {
		return true, nil
	}
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	if database == nil {
		return false, nil
	}
	hasAdmin, err := db.HasAdmin(ctx, database)
	if err != nil {
		return false, err
	}
	if hasAdmin {
		s.configured.Store(true)
		return true, nil
	}
	return false, nil
}

// EnableSetupToken generates and stores a cryptographically random one-time setup token required to complete the setup wizard when starting unconfigured.
func (s *Server) EnableSetupToken() string {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if s.setupToken == "" {
		s.setupToken = strings.TrimSpace(os.Getenv("FL_SETUP_TOKEN"))
		if s.setupToken == "" {
			s.setupToken = newUploadID()
		}
	}
	return s.setupToken
}

func (s *Server) isConfigured() bool {
	configured, err := s.CheckConfigured(context.Background())
	if err != nil {
		// Fail closed on DB error: do not report "not configured" when the DB is unhealthy.
		return true
	}
	return configured
}

func (s *Server) initDrives(ctx context.Context) {
	s.storageDrives = make(map[string]storage.Provider)
	s.driveInitErrors = make(map[string]error)

	if s.cfg == nil {
		return
	}
	s.cfg.EnsureDrives()

	for _, drive := range s.cfg.Drives {
		if !drive.Enabled {
			continue
		}
		p, err := storage.NewProviderFromDrive(ctx, drive)
		if err == nil {
			s.storageDrives[drive.ID] = p
		} else {
			s.driveInitErrors[drive.ID] = err
			logger.Error("Failed to initialize drive %s (%s): %v", drive.Name, drive.ID, err)
		}
	}

	// Set s.storage to the designated default drive
	defID := s.cfg.DefaultDriveID
	if p, ok := s.storageDrives[defID]; ok {
		s.storage = p
	} else {
		for _, drive := range s.cfg.Drives {
			if drive.IsDefault {
				if p, ok := s.storageDrives[drive.ID]; ok {
					s.storage = p
					break
				}
			}
		}
		if s.storage == nil {
			if p, err := storage.NewProvider(ctx, s.cfg); err == nil {
				s.storage = p
			}
		}
	}
}

// getProvider locks s.mu itself: calling it with s.mu held deadlocks as soon as a writer is waiting.
func (s *Server) getProvider(driveID string) storage.Provider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p, ok := s.storageDrives[driveID]; ok {
		return p
	}
	if driveID == "" || driveID == "default" || (s.cfg != nil && driveID == s.cfg.DefaultDriveID) {
		return s.storage
	}
	if driveID == "local" || driveID == "s3" {
		if s.cfg != nil {
			for _, d := range s.cfg.Drives {
				if d.Type == driveID {
					if p, ok := s.storageDrives[d.ID]; ok {
						return p
					}
				}
			}
		}
		return s.storage
	}
	return nil
}

func (s *Server) getUploadProvider(driveID string) (storage.Provider, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.cfg == nil {
		return nil, "", errors.New("server configuration not initialized")
	}

	var targetDrive *config.Drive
	if driveID == "" || driveID == "default" {
		for i := range s.cfg.Drives {
			if s.cfg.Drives[i].ID == s.cfg.DefaultDriveID || s.cfg.Drives[i].IsDefault {
				targetDrive = &s.cfg.Drives[i]
				break
			}
		}
		if targetDrive == nil && len(s.cfg.Drives) > 0 {
			targetDrive = &s.cfg.Drives[0]
		}
	} else {
		for i := range s.cfg.Drives {
			if s.cfg.Drives[i].ID == driveID {
				targetDrive = &s.cfg.Drives[i]
				break
			}
		}
	}

	if targetDrive == nil {
		if driveID == "" || driveID == "default" {
			if s.storage != nil {
				return s.storage, "default", nil
			}
			return nil, "", errors.New("default storage drive is not configured")
		}
		return nil, "", fmt.Errorf("storage drive %q not found", driveID)
	}

	if !targetDrive.Enabled {
		return nil, "", fmt.Errorf("storage drive %q is disabled", targetDrive.Name)
	}

	p, ok := s.storageDrives[targetDrive.ID]
	if !ok || p == nil {
		if initErr, hasErr := s.driveInitErrors[targetDrive.ID]; hasErr && initErr != nil {
			return nil, "", fmt.Errorf("storage drive %q is unavailable: %w", targetDrive.Name, initErr)
		}
		return nil, "", fmt.Errorf("storage drive %q is unavailable", targetDrive.Name)
	}

	return p, targetDrive.ID, nil
}

func (s *Server) healthHandler(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	database := s.db
	s.mu.RUnlock()
	if database != nil {
		if err := database.PingContext(r.Context()); err != nil {
			s.internalError(w, r, "Database health check ping failed", err)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status": "ok"}`))
}

type responseWriter struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int64
	wroteHeader  bool
}

func (rw *responseWriter) WriteHeader(code int) {
	if !rw.wroteHeader {
		rw.statusCode = code
		rw.wroteHeader = true
		rw.ResponseWriter.WriteHeader(code)
	}
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	n, err := rw.ResponseWriter.Write(b)
	rw.bytesWritten += int64(n)
	return n, err
}

// ReadFrom delegates to the wrapped writer so sendfile(2) keeps working when requests are logged.
func (rw *responseWriter) ReadFrom(src io.Reader) (int64, error) {
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	n, err := io.Copy(rw.ResponseWriter, src)
	rw.bytesWritten += n
	return n, err
}

func (rw *responseWriter) Flush() {
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (rw *responseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

func parsePeerAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap(), true
	}
	return netip.Addr{}, false
}

func trustedProxyPrefixes(configured []string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, entry := range configured {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if p, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, p)
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return prefixes
}

func isAddrInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// isTrustedProxyRequest reports whether ReverseProxy is enabled and the direct TCP peer (r.RemoteAddr)
// belongs to the explicitly configured TrustedProxies CIDR list.
func isTrustedProxyRequest(r *http.Request, cfg *config.Config) bool {
	if r == nil || cfg == nil || !cfg.ReverseProxy {
		return false
	}
	peerAddr, ok := parsePeerAddr(r.RemoteAddr)
	if !ok {
		return false
	}
	return isAddrInPrefixes(peerAddr, trustedProxyPrefixes(cfg.TrustedProxies))
}

func (s *Server) clientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	if isTrustedProxyRequest(r, cfg) {
		prefixes := trustedProxyPrefixes(cfg.TrustedProxies)
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			var validHops []string
			for _, part := range parts {
				if addr, ok := parsePeerAddr(part); ok {
					validHops = append(validHops, addr.String())
				}
			}
			// Walk right-to-left and return the rightmost untrusted hop
			for i := len(validHops) - 1; i >= 0; i-- {
				addr, _ := netip.ParseAddr(validHops[i])
				if !isAddrInPrefixes(addr, prefixes) {
					return validHops[i]
				}
			}
			if len(validHops) > 0 {
				return validHops[0]
			}
		}
		if xrip := r.Header.Get("X-Real-IP"); xrip != "" {
			if addr, ok := parsePeerAddr(xrip); ok {
				return addr.String()
			}
		}
	}
	if addr, ok := parsePeerAddr(r.RemoteAddr); ok {
		return addr.String()
	}
	return r.RemoteAddr
}

func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// HTTP requests are only logged in debug mode; skip all bookkeeping otherwise.
		if !logger.IsDebug() {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		holder := &requestAuthHolder{}
		r = r.WithContext(context.WithValue(r.Context(), authHolderCtxKey{}, holder))

		defer func() {
			duration := time.Since(start)
			username := holder.username
			if username == "" {
				if uname, ok := usernameFrom(r.Context()); ok {
					username = uname
				}
			}
			if username == "" && !holder.checked {
				path := r.URL.Path
				isStaticOrProbe := strings.HasPrefix(path, "/static/") || path == "/logo" || path == "/favicon.ico" || path == "/health" || path == "/robots.txt"
				if !isStaticOrProbe {
					if cookie, err := r.Cookie("session"); err == nil && cookie.Value != "" {
						if claims, ok := s.parseSessionClaims(cookie.Value); ok {
							username = claims.Username
						}
					}
				}
			}
			logger.HTTP(r.Method, r.URL.Path, rw.statusCode, duration, s.clientIP(r), username)
		}()

		next.ServeHTTP(rw, r)
	})
}

func (s *Server) recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.internalError(w, r, "PANIC in HTTP handler", fmt.Errorf("%v", rec))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

var allowedPreviewBots = []string{
	"discordbot",
	"twitterbot",
	"telegrambot",
	"slackbot",
	"whatsapp",
	"facebookexternalhit",
	"linkedinbot",
	"viber",
	"skypeuripreview",
	"vkshare",
	"pinterest",
}

var blockedSearchBotTokens = []string{
	"googlebot",
	"adsbot-google",
	"mediapartners-google",
	"googleother",
	"google-extended",
	"bingbot",
	"bingpreview",
	"msnbot",
	"adidxbot",
	"slurp",
	"duckduckbot",
	"duckduckgo",
	"baiduspider",
	"yandexbot",
	"yandeximages",
	"yandex",
	"sogou",
	"exabot",
	"ia_archiver",
	"archive.org_bot",
	"ahrefsbot",
	"semrushbot",
	"mj12bot",
	"dotbot",
	"petalbot",
	"bytespider",
	"gptbot",
	"chatgpt-user",
	"oai-searchbot",
	"claudebot",
	"anthropic-ai",
	"ccbot",
	"perplexitybot",
	"applebot",
	"seznambot",
	"qwantify",
	"blexbot",
	"dataforseobot",
	"rogerbot",
	"screaming frog",
	"amazonbot",
	"youbot",
	"diffbot",
	"cohere-ai",
	"meta-externalagent",
	"facebookbot",
	"searchbot",
	"spider",
	"crawler",
}

// isSearchEngineBot returns true if the User-Agent belongs to a search engine or indexing bot,
// while allowing social/chat link-preview bots (like Discordbot, Twitterbot, TelegramBot).
func isSearchEngineBot(uaStr string) bool {
	if uaStr == "" {
		return false
	}
	ua := strings.ToLower(uaStr)
	for _, allowed := range allowedPreviewBots {
		if strings.Contains(ua, allowed) {
			return false
		}
	}
	for _, token := range blockedSearchBotTokens {
		if strings.Contains(ua, token) {
			return true
		}
	}
	return false
}

func (s *Server) indexingProtectionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		blockIndexing := s.cfg != nil && s.cfg.BlockIndexing
		s.mu.RUnlock()

		if blockIndexing {
			w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet, noimageindex")
			if r.URL.Path != "/robots.txt" && isSearchEngineBot(r.UserAgent()) {
				logger.Debug("Blocked search engine bot from %s (UA: %s)", s.clientIP(r), r.UserAgent())
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) robotsTxtHandler(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	blockIndexing := s.cfg != nil && s.cfg.BlockIndexing
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if blockIndexing {
		w.Write([]byte("User-agent: *\nDisallow: /\n"))
		return
	}
	w.Write([]byte("User-agent: *\nAllow: /\n"))
}

// internalError logs the error to the backend console ONLY and returns a generic "Internal Server Error" to the client.
func (s *Server) internalError(w http.ResponseWriter, r *http.Request, msg string, err error) {
	if err != nil {
		logger.Error("%s: %v", msg, err)
	} else {
		logger.Error("%s", msg)
	}

	if r != nil && (strings.Contains(r.Header.Get("Accept"), "application/json") || strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/webauthn/") || strings.HasPrefix(r.URL.Path, "/settings/2fa/generate") || strings.HasPrefix(r.URL.Path, "/settings/webauthn/")) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error": "Internal Server Error"}`))
		return
	}
	http.Error(w, "Internal Server Error", http.StatusInternalServerError)
}
