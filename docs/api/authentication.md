# Authentication

## `GET|POST /setup`: first-run wizard

Only works while FileLine is not configured; afterwards it redirects to `/login`. The form (as
`application/x-www-form-urlencoded`) takes:

| Field | Meaning |
|---|---|
| `setup_token` | The one-time token printed at start-up (required) |
| `username`, `password` | The administrator account |
| `db_type` | `sqlite` (with `sqlite_url`) or `postgres` (with `pg_host`, `pg_port`, `pg_user`, `pg_password`, `pg_db`, `pg_sslmode`) |
| `storage_type` | `local` (with `local_path`) or `s3` (with `s3_endpoint`, `s3_region`, `s3_bucket`, `s3_access_key`, `s3_secret_key`, `s3_protocol`, `s3_skip_ssl_verify`) |

Success: `302` to `/login`. Wrong token: `403`.

## `GET|POST /login`

Form fields `username`, `password`. Success: `302` to `/` with the `session` cookie, or `302` to
`/login/2fa` with a short-lived `2fa_session` cookie when the account has TOTP. Failure: `302` back
to `/login?error=...`. Too many attempts: `429`.

## `GET|POST /login/2fa`

Form field `code`: a 6-digit TOTP code (each code is accepted once). Success: `302` to `/` with
the `session` cookie.

## `GET|POST /reset-password` (also `/forgot-password`)

Form fields `username`, `recovery_code`, `new_password`, `confirm_password`. The recovery code is
used up; all sessions of the account end.

## `POST /logout`

Clears the session cookie; `302` to `/login`.

## Passkeys (WebAuthn)

| Endpoint | Body | Response |
|---|---|---|
| `GET /webauthn/login/begin` | none | `PublicKeyCredentialRequestOptions` JSON, plus a `wa_login_session` cookie |
| `POST /webauthn/login/finish` | The browser's assertion (`navigator.credentials.get()` result) as JSON | `{"status": "ok", "redirect": "/"}` and the `session` cookie; `400` on failure |

Passkeys need `domain` set to the host name the browser uses, served over HTTPS.
