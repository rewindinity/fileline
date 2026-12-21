# FileLine HTTP API

FileLine is a web application first: most endpoints serve HTML pages and accept HTML form posts
from those pages, answering with a redirect. A few endpoints return JSON for the browser scripts
(chunked uploads, statistics, passkeys, storage tools). All of them are listed here by category;
the complete machine-readable description is [openapi.yaml](openapi.yaml) (OpenAPI 3.1).

| Category | Page | Endpoints |
|---|---|---|
| Public | [public.md](public.md) | `/f/{path}`, `/oembed`, `/health`, `/robots.txt`, `/logo`, `/static/*` |
| Authentication | [authentication.md](authentication.md) | `/setup`, `/login`, `/login/2fa`, `/reset-password`, `/logout`, `/webauthn/login/*` |
| Files | [files.md](files.md) | `/`, `/files`, `/edit`, `/delete`, `/api/files/stats` |
| Uploads | [uploads.md](uploads.md) | `/upload`, `/api/upload/init`, `/api/upload/chunk`, `/api/upload/complete` |
| Account and security | [account.md](account.md) | `/settings/account`, `/settings/password`, `/settings/2fa/*`, `/settings/recovery/*`, `/webauthn/register/*`, `/settings/webauthn/*` |
| Administration | [administration.md](administration.md) | `/settings*`, `/settings/action/{action}`, `/settings/users/*`, `/api/admin/storage/*` |

## Conventions

- **Authentication**: a `session` cookie (HS256 JWT, HttpOnly, SameSite=Lax, 24 hours), set by
  `/login`, `/login/2fa` or `/webauthn/login/finish`. There are no API tokens. Without a valid
  session, protected endpoints redirect to `/login` (`302`); before the first setup, to `/setup`.
- **Roles**: `admin` (the account created by the wizard) and subusers. Admin-only endpoints answer
  `403` or redirect with an error for subusers.
- **Cross-origin protection**: unsafe methods (`POST` and others) must come from the same origin
  (browsers send `Sec-Fetch-Site`/`Origin`; requests without those headers, like `curl`, are
  allowed). Requests from another site are rejected with `403`.
- **Body limits**: 1 MB for most routes, 64 KB for small forms and JSON; uploads are limited by
  `max_upload_size_mb` and the chunk size.
- **Errors**: JSON endpoints answer with a plain-text body and a status code, except where a page
  says otherwise (`{"success": false, "error": "..."}`). Form endpoints redirect back with
  `?error=...` or `?success=...` in the query string.
- **Rate limits**: login, 2FA, password reset and passkey login are limited per client IP
  (`429 Too Many Requests`).

## Example: uploading a large file from a script

```sh
# 1. log in (the cookie jar keeps the session)
curl -c jar -d username=admin -d 'password=...' https://files.example.com/login
# 2. reserve an upload: total_chunks = ceil(size / chunk_size_mb)
curl -b jar -H 'Content-Type: application/json' \
  -d '{"file_name":"video.mp4","total_size":31457280,"total_chunks":3}' \
  https://files.example.com/api/upload/init          # {"upload_id":"..."}
# 3. send each chunk, then complete
curl -b jar -F upload_id=ID -F chunk_index=0 -F chunk=@part0 https://files.example.com/api/upload/chunk
curl -b jar -H 'Content-Type: application/json' -d '{"upload_id":"ID"}' \
  https://files.example.com/api/upload/complete       # {"success":true}
```

Accounts with 2FA need the extra `/login/2fa` step (see [authentication.md](authentication.md)).
