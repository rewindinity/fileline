# Architecture

FileLine is a Go HTTP server that renders HTML pages from embedded templates and stores file
metadata in SQL and file contents in local or S3 storage. The current file and symbol map is
`.codemap/CODEMAP.md`.

## Packages

| Package | Responsibility |
|---|---|
| `cmd/server` | Entry point: flags, config path resolution, `-healthcheck`, graceful shutdown |
| `internal/config` | `Config`: load/save `config.json`, environment overrides (`FL_*`), defaults, key generation, drives |
| `internal/server` | Everything HTTP: routes (`server.go`), login/sessions/2FA/passkeys (`auth.go`, `security.go`), uploads (`upload.go`), file pages and downloads (`files.go`), settings and users (`settings.go`), storage import (`import.go`), rate limiting, minifying, security headers |
| `internal/db` | SQLite (`modernc.org/sqlite`, pure Go) or PostgreSQL (`pgx`): schema migrations, users, files, read statistics, TOTP secret encryption |
| `internal/storage` | `Provider` interface with `LocalProvider` (sandboxed with `os.Root`) and `S3Provider` (AWS SDK v2); staged (chunked) uploads, ranges, listing |
| `internal/auth` | WebAuthn user adapter for `go-webauthn` |
| `internal/translations` | UI strings in 9 languages (`*.json`), embedded |
| `internal/logger` | Levelled logging with sanitising of user input |
| `web` | Embedded templates (`web/templates`) and static assets (`web/static`) |

## Request flow

```text
client ─▶ recovery ─▶ logging ─▶ security headers ─▶ indexing protection ─▶ body size limit
       ─▶ cross-origin protection ─▶ mux
                                                                                    │
                    public routes (/f/, /oembed, /login, /setup, ...) ◀──────────────┤
                    requireAuth(handler): setup done? valid session? ◀───────────────┘
```

- **Before setup** every protected route redirects to `/setup`, which needs the one-time token
  printed at start-up.
- **Sessions** are HS256 JWTs in the `session` cookie (HttpOnly, SameSite=Lax, Secure behind
  HTTPS, 24 h). Each user has a session version; changing the password or the 2FA setup bumps
  it and invalidates every older cookie.
- **API tokens** (`tokens.go`): `Authorization: Bearer flt_...`, stored as SHA-256 hashes with scopes.
  Only routes wrapped in `allowToken` or `apiAuth` accept them. The request then runs as the owner with
  the role `user`, so a token never has admin rights.
- **Headers**: a strict Content-Security-Policy, `X-Frame-Options`, `nosniff`, HSTS (with HTTPS),
  `Referrer-Policy`, `Permissions-Policy`, and `X-Robots-Tag` when `block_indexing` is on.
- **CSRF**: state-changing requests are checked by Go's `http.CrossOriginProtection`
  (`Sec-Fetch-Site`/`Origin`), with the configured public origin trusted.
- **2FA**: TOTP (secrets encrypted with AES-GCM using `data_key`), WebAuthn passkeys and one
  recovery code. Passwords use bcrypt. A passkey used without PIN or biometrics still needs the TOTP
  code of an account that has one. Adding a passkey, changing 2FA, the recovery code or the password
  requires the password or a TOTP code again (`reauthenticate`).
- **Rate limits** (`ratelimit.go`) reserve an attempt *before* the credential is checked, so parallel
  requests cannot exceed them. They count per client (IPv6: per /64; `trusted_proxies` decides when
  `X-Forwarded-For` is believed) and per account. A signed `fl_device` cookie gives browsers that
  logged in before their own account counter, so strangers cannot lock the owner out of them.
- **Messages in redirects** (`?error=`, `?success=`) are shown only if FileLine uses them itself
  (`notices.go`).
- **Locks**: `getProvider` and `limiter` take `s.mu`; never call them while holding it.

## Files and uploads

- Small files go through `POST /upload` (multipart). Files above `chunk_threshold_mb` are sent by
  the browser in chunks: `init` reserves an upload (max 5 per user, 1 h TTL), `chunk` streams each
  piece into a staged upload (`chunks_dir` on disk, or S3 multipart), `complete` checks size and
  quota, moves the object into place and records it.
- Every file gets a short `url_path`; `/f/<url_path>` shows a preview page with Open Graph and
  oEmbed tags, `?raw=1` serves the bytes (with HTTP ranges) and `?download=1` forces a download.
  Private files answer 404 to everyone but the owner and admins.
- Reads are recorded (device type from the User-Agent, bots separated) by a batching writer, for
  the per-file statistics.
- Links can have a password, a download limit and an expiry date (`internal/server/links.go`).
  `serveFileHandler` calls `passGate` before anything else that depends on the file. Its page checks
  the password, counts the download in one atomic `UPDATE` and sets a signed cookie for the file.
- A background janitor removes expired chunk uploads, temporary files a crash left behind, and files
  that are to be deleted when their link ends.
- With `encrypt_files`, content is encrypted while it is received (`internal/storage/encrypt.go`);
  `files.enc_key` holds the wrapped key and is empty for unencrypted files. See
  [security.md](security.md).

## Performance notes

- **Downloads** from local drives over plain HTTP/1.1 (the usual setup behind a reverse proxy) use
  `sendfile(2)`. Every `http.ResponseWriter` wrapper on that path must implement `io.ReaderFrom`,
  otherwise the bytes silently go through user space again.
- **Sessions** are resolved for private files and rendered pages only: the bytes of a public file do
  not depend on who asks.
- **SQLite** queries with constant text run through a prepared statement cache
  (`internal/db/stmtcache.go`). Never pass it a query with values formatted into the text.
- **The 404 and login pages** of visitors who are not logged in are cached as finished bytes. The
  cache key (`guestPageKey`) contains every setting those templates use; extend it with them.
- **S3** requests must know their `Content-Length`: pass seekable readers or declare the size.

## Storage drives

The primary storage (`storage_type`) plus any number of extra `drives` (local or S3). Admins can
assign drives and quotas to subusers, scan a drive for objects that are not in the database, and
import them.

## Database

Tables: `users` (role `admin` or subuser, quota, 2FA and passkey data, session version), `files`
(owner, drive, storage key, `url_path`, privacy, stats flag), `file_reads`, `api_tokens`. Migrations in
`internal/db/migrations.go` run at start-up for both SQLite (WAL mode) and PostgreSQL.

## Secrets in `config.json`

`jwt_key` signs sessions; `data_key` encrypts TOTP secrets and file keys. Both are generated on first start if
missing (or come from `FL_JWT_KEY` / `FL_DATA_KEY`). Losing `data_key` disables everyone's TOTP
and makes encrypted files unreadable;
changing `jwt_key` logs everyone out.

`data_key` is changed with two keys at once (`internal/db/rekey.go`, `internal/server/datakey.go`):
`config.json` gets the new key and keeps the old one as `data_key_old`, everything is encrypted with the
new key, then the old one is removed. Code that stores something encrypted with the data key must hold
`secretWrites` from encrypting to writing the row, and must be added to `RewrapSecrets`.
