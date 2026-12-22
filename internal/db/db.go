package db

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"fileline/internal/config"
	"fileline/internal/logger"
)

// buildSQLiteDSN appends SQLite pragmas and _txlock=immediate safely even when rawURL already has query parameters.
func buildSQLiteDSN(rawURL string) string {
	base, rawQuery, _ := strings.Cut(rawURL, "?")
	q, _ := url.ParseQuery(rawQuery)
	existingPragmas := make(map[string]bool)
	for _, p := range q["_pragma"] {
		if name, _, ok := strings.Cut(p, "("); ok {
			existingPragmas[strings.ToLower(strings.TrimSpace(name))] = true
		}
	}
	defaultPragmas := []struct {
		name string
		expr string
	}{
		{"foreign_keys", "foreign_keys(1)"},
		{"journal_mode", "journal_mode(WAL)"},
		{"synchronous", "synchronous(NORMAL)"},
		{"busy_timeout", "busy_timeout(5000)"},
	}
	for _, dp := range defaultPragmas {
		if !existingPragmas[dp.name] {
			q.Add("_pragma", dp.expr)
		}
	}
	if !q.Has("_txlock") {
		q.Set("_txlock", "immediate")
	}
	return base + "?" + q.Encode()
}

// applyPostgresTLS ensures that the PostgreSQL DSN reflects the desired TLS setting.
func applyPostgresTLS(rawURL string, useTLS bool) string {
	if strings.HasPrefix(rawURL, "postgres://") || strings.HasPrefix(rawURL, "postgresql://") {
		parsed, err := url.Parse(rawURL)
		if err == nil {
			q := parsed.Query()
			sslMode := strings.ToLower(strings.TrimSpace(q.Get("sslmode")))
			if useTLS {
				if sslMode == "" || sslMode == "disable" {
					q.Set("sslmode", "require")
				}
			} else {
				q.Set("sslmode", "disable")
			}
			parsed.RawQuery = q.Encode()
			return parsed.String()
		}
	}

	// Key-value DSN style (e.g., "host=localhost port=5432 user=... sslmode=...")
	if strings.Contains(rawURL, "sslmode=") {
		re := regexp.MustCompile(`sslmode=\S+`)
		if useTLS {
			return re.ReplaceAllStringFunc(rawURL, func(m string) string {
				val := strings.TrimPrefix(m, "sslmode=")
				if val == "disable" {
					return "sslmode=require"
				}
				return m
			})
		}
		return re.ReplaceAllString(rawURL, "sslmode=disable")
	}

	if useTLS {
		return rawURL + " sslmode=require"
	}
	return rawURL + " sslmode=disable"
}

var sslModePattern = regexp.MustCompile(`sslmode=([A-Za-z-]+)`)

// requestedSSLMode returns the sslmode written in a PostgreSQL connection string, or "".
func requestedSSLMode(dsn string) string {
	if m := sslModePattern.FindStringSubmatch(dsn); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

// restrictSQLiteFile makes the database readable by its owner only: it holds password hashes, passkeys
// and private file names. SQLite gives its -wal and -shm files the mode of the database. Errors are
// left to SQLite, which reports an unusable path itself.
func restrictSQLiteFile(sqliteURL string) {
	path, query, _ := strings.Cut(strings.TrimPrefix(sqliteURL, "file:"), "?")
	if path == "" || strings.HasPrefix(path, ":memory:") || strings.Contains(query, "mode=") {
		return
	}
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600); err == nil {
		_ = f.Close()
	}
	for _, p := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o077 != 0 {
			_ = os.Chmod(p, fi.Mode().Perm()&^0o077)
		}
	}
}

// InitDB initializes the database connection based on provided configuration
func InitDB(ctx context.Context, cfg *config.Config) (*sql.DB, error) {
	var driver, dsn string

	switch cfg.DBType {
	case "postgres":
		driver = "pgx"
		dsn = cfg.PostgresURL
		if dsn == "" {
			return nil, fmt.Errorf("postgres url is empty")
		}
		dsn = applyPostgresTLS(dsn, cfg.PostgresTLS || cfg.DBTLS)
	case "sqlite":
		driver = "sqlite"
		dsn = buildSQLiteDSN(cfg.SQLiteURL)
	default:
		return nil, fmt.Errorf("unsupported database type: %s", cfg.DBType)
	}

	if cfg.DBType == "sqlite" {
		restrictSQLiteFile(cfg.SQLiteURL)
	} else if mode := requestedSSLMode(cfg.PostgresURL); !cfg.PostgresTLS && !cfg.DBTLS && mode != "" && mode != "disable" {
		logger.Warn("postgres_url asks for sslmode=%s but postgres_tls is off: the database connection is NOT encrypted. Set postgres_tls (FL_POSTGRES_TLS) to true.", mode)
	}

	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}
	// Configure connection pool based on backend concurrency characteristics
	if cfg.DBType == "sqlite" {
		if cfg.SQLiteURL == ":memory:" || strings.HasPrefix(cfg.SQLiteURL, ":memory:?") {
			// A plain ":memory:" SQLite DSN creates a distinct private in-memory DB per connection,
			// so cap the pool to 1 connection to keep schema and rows on a single shared handle.
			db.SetMaxOpenConns(1)
			db.SetMaxIdleConns(1)
			db.SetConnMaxLifetime(0)
			db.SetConnMaxIdleTime(0)
		} else {
			// WAL readers run in parallel, so the pool follows the CPU count. SQLite allows only one
			// writer though: past 8 connections waiting writers get long tail latencies.
			conns := min(max(runtime.GOMAXPROCS(0), 4), 8)
			db.SetMaxOpenConns(conns)
			db.SetMaxIdleConns(conns)
			db.SetConnMaxLifetime(30 * time.Minute)
			db.SetConnMaxIdleTime(5 * time.Minute)
		}
	} else {
		db.SetMaxOpenConns(25)
		db.SetMaxIdleConns(10)
		db.SetConnMaxLifetime(30 * time.Minute)
		db.SetConnMaxIdleTime(5 * time.Minute)
	}
	// Verify connection
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}
	if cfg.DBType == "sqlite" {
		enableStmtCache(db)
	}
	return db, nil
}
