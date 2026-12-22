package db

import (
	"context"
	"database/sql"
	"sync"
)

// stmtCache keeps prepared statements for the small, fixed set of hot queries. SQLite compiles the
// SQL text on every ad-hoc query, which costs more than executing a primary-key lookup.
type stmtCache struct {
	mu    sync.RWMutex
	stmts map[string]*sql.Stmt
}

// stmtCaches maps *sql.DB to its *stmtCache. Only SQLite handles opened by InitDB are registered:
// pgx already caches prepared statements per connection.
var stmtCaches sync.Map

func enableStmtCache(database *sql.DB) {
	stmtCaches.Store(database, &stmtCache{stmts: make(map[string]*sql.Stmt)})
}

func (c *stmtCache) get(ctx context.Context, database *sql.DB, query string) (*sql.Stmt, error) {
	c.mu.RLock()
	stmt, ok := c.stmts[query]
	c.mu.RUnlock()
	if ok {
		return stmt, nil
	}
	// Prepared outside the lock: it needs a pooled connection and must not block other queries.
	stmt, err := database.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if existing, ok := c.stmts[query]; ok {
		c.mu.Unlock()
		_ = stmt.Close()
		return existing, nil
	}
	c.stmts[query] = stmt
	c.mu.Unlock()
	return stmt, nil
}

// cachedStmt returns the prepared statement for query, or nil when it must run ad hoc.
// Call it only with constant query strings: the cache is never evicted.
func cachedStmt(ctx context.Context, database *sql.DB, query string) *sql.Stmt {
	c, ok := stmtCaches.Load(database)
	if !ok {
		return nil
	}
	stmt, err := c.(*stmtCache).get(ctx, database, query)
	if err != nil {
		return nil // the ad-hoc query reports the error
	}
	return stmt
}

// queryRowCached is QueryRowContext through the prepared statement cache (constant queries only).
func queryRowCached(ctx context.Context, database *sql.DB, query string, args ...any) *sql.Row {
	if stmt := cachedStmt(ctx, database, query); stmt != nil {
		return stmt.QueryRowContext(ctx, args...)
	}
	return database.QueryRowContext(ctx, query, args...)
}

// queryCached is QueryContext through the prepared statement cache (constant queries only).
func queryCached(ctx context.Context, database *sql.DB, query string, args ...any) (*sql.Rows, error) {
	if stmt := cachedStmt(ctx, database, query); stmt != nil {
		return stmt.QueryContext(ctx, args...)
	}
	return database.QueryContext(ctx, query, args...)
}
