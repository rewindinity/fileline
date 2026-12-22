# Account and security

Session required. These act on the logged-in user.

| Endpoint | Form / body | Result |
|---|---|---|
| `GET /settings/account` | | Account page (2FA, passkeys, recovery code) |
| `POST /settings/password` | `current_password`, `new_password` | Changes the password and ends all other sessions |
| `POST /settings/2fa/generate` | | `200 {"secret": "...", "url": "otpauth://..."}`: a new TOTP secret to scan |
| `POST /settings/2fa/verify` | `code`, `current_password` | Turns TOTP on once a code from the new secret is correct |
| `POST /settings/2fa/disable` | `code` | Turns TOTP off |
| `POST /settings/recovery/generate` | `current_password` (or `password`), and `totp_code` (or `code`) when 2FA is on; form or JSON | Form: redirect, the code is shown once on the account page. JSON (`Content-Type: application/json`): `{"status": "ok", "recovery_code": "..."}` |
| `POST /settings/recovery/ack` | | Marks the shown recovery code as saved (hides it) |
| `POST /settings/tokens/create` | JSON: `name`, `scopes` (`upload`, `read`, `manage`), `expires_days` (`0` for never), `current_password` or `totp_code` | `201 {"token": "flt_..."}`, shown only here. Errors: `{"error": "..."}` with `400`, `403` (wrong password or code), `409` (50 tokens), `429` |
| `POST /settings/tokens/delete` | `id` | Revokes a token |
| `POST /webauthn/register/begin` | JSON: `current_password` or `totp_code` | `PublicKeyCredentialCreationOptions` JSON; `403` when the password or code is wrong |
| `POST /webauthn/register/finish?name={label}` | The browser's attestation JSON | `200 {"status": "ok"}` |
| `POST /settings/webauthn/rename` | `id`, `name` (form or JSON) | Renames a passkey |
| `POST /settings/webauthn/delete` | `id` (form or JSON) | Removes a passkey |

Changing the password or the TOTP secret increments the account's session version, which signs
out every other browser. Passkeys and API tokens stay valid.

Wrong passwords and codes sent to these endpoints are limited to 10 per account in 15 minutes. After
that JSON requests get `429` with `Retry-After`, forms are redirected with an error message.
