# AGENTS.md: FileLine

Instructions for code agents (Claude Code, Codex, Cursor and others) working in this repository.
People are welcome to read it too; the user documentation starts at [README.md](README.md).

## What this project is

FileLine is a self-hosted file sharing server written in Go: a single static binary
(`CGO_ENABLED=0`) with embedded HTML templates, CSS, fonts and translations. Users upload files in
the browser (chunked for large files), get short `/f/<path>` links with rich previews, and manage
users, quotas and storage drives (local or S3). Data lives in SQLite or PostgreSQL. Login supports
passwords (bcrypt), TOTP, passkeys (WebAuthn) and a recovery code.

It runs on the internet and holds other people's files: security and backwards compatibility of
`config.json`, the database schema and share links matter more than new features.

## Code map: refresh it before and after every task (mandatory)

1. **Before you start:** run `make map`, then read `.codemap/CODEMAP.md`.
2. **Find code with the map, not by browsing:** `grep ' Name' .codemap/symbols.txt`, or
   `tools/codemap/codemap.sh def|outline|callers|callees|refs|tests NAME`
   (methods as `Server.uploadHandler`). Results are matched by name, not type: confirm in the
   source before editing.
3. **When you finish** any task that changed code: run `make map` and include `.codemap/` in the
   change. CI fails when the map is stale.

If `make map` fails because Go or a C compiler is missing, try `make map-tool-download` (prebuilt
binary of the pinned version, Linux and Windows); if that fails too, say so in your report; never skip it
silently.

## Commands

| Task | Command |
|---|---|
| Run locally | `make run` (data in `./data`, `./uploads`, `./chunks`; the setup token is printed) |
| Build | `make build` |
| Tests (race detector) | `make test`; one package: `go test -race ./internal/server/ -run TestName` |
| Lint | `make lint` (vet + staticcheck) |
| All pull request checks | `make validate` |
| OpenAPI lint | `make openapi` (needs Node.js) |

## Where things are

| Area | Location |
|---|---|
| Entry point, flags, `-healthcheck` | `cmd/server/main.go` |
| Config file, `FL_*` env overrides, defaults, drives | `internal/config/config.go` |
| All routes and middleware chain | `internal/server/server.go` (`routes`) |
| Login, sessions (JWT), 2FA login, passkey login, setup | `internal/server/auth.go` |
| Account security (TOTP, recovery, passkeys) | `internal/server/security.go` |
| Uploads (single and chunked), janitor | `internal/server/upload.go` |
| File pages, downloads, oEmbed, list, edit, delete, stats | `internal/server/files.go` |
| Settings, users, quotas, S3 test | `internal/server/settings.go`, `network_settings.go` |
| API tokens, JSON file API | `internal/server/tokens.go`, `api_files.go` |
| Link passwords, limits, expiry | `internal/server/links.go` |
| Changing `data_key` | `internal/server/datakey.go`, `internal/db/rekey.go` |
| Storage scan/import | `internal/server/import.go` |
| Input validation, file names, rate limiting | `internal/server/validation.go`, `filenames.go`, `ratelimit.go` |
| Database: schema, migrations, queries, TOTP encryption | `internal/db/` |
| Storage providers (local with `os.Root`, S3) | `internal/storage/storage.go` |
| UI templates and assets (embedded) | `web/templates/`, `web/static/` |
| UI strings (9 languages) | `internal/translations/*.json` |

Architecture: [docs/architecture.md](docs/architecture.md). HTTP endpoints:
[docs/api/](docs/api/README.md) and [docs/api/openapi.yaml](docs/api/openapi.yaml).

## Rules

- **Routes:** new endpoints go behind `requireAuth` unless deliberately public; check ownership
  (`f.UserID == user.ID` or admin) and limit request bodies (`http.MaxBytesReader`). Update
  `docs/api/*.md` and `docs/api/openapi.yaml` in the same change.
- **Config and schema:** new `config.json` keys need a default, an `FL_*` variable where sensible,
  and a row in `docs/configuration.md`. Schema changes go through `internal/db/migrations.go` for
  both SQLite and PostgreSQL and must work on existing databases.
- **Share links** (`/f/<path>`) must keep working across versions.
- **Secrets:** never log passwords, tokens, TOTP secrets or keys; use `logger.Sanitize` for user
  input in logs.
- **UI strings:** add every new key to all translation files.
- Keep `CGO_ENABLED=0` working: no cgo dependencies. Ask before adding any dependency.
- Never commit, push or tag unless asked. There is no CHANGELOG: release notes are generated from
  pull requests.
- Plans, notes, scratch files and agent skills stay out of git (see `.gitignore`).

## Definition of done

1. `make validate` passes; new behaviour has tests (`*_test.go` next to the code).
2. Docs updated: `docs/api/` for endpoints, `docs/configuration.md` for settings, README for
   user-visible features.
3. `make map` was run last and `.codemap/` is part of the change.
