# Security

What FileLine protects, what is optional, and what is up to you. The request flow and the login rules
are described in [architecture.md](architecture.md).

## Encryption of stored files (optional)

Off by default: files are stored as they are. Turn it on in **Settings → Storage** or with
`encrypt_files` / `FL_ENCRYPT_FILES`.

- Applies to files uploaded from then on, on local and S3 drives. Existing and imported files stay as
  they are and keep working. Turning it off again keeps encrypted files readable.
- Links, previews, HTTP ranges and quotas work as before. S3 drives with public redirects serve
  encrypted files through FileLine, because S3 cannot decrypt them.
- Temporary files of uploads are encrypted too; plaintext is not written to the disk.

**How:** each file has its own random AES-256-GCM key and is stored in 64 KiB segments. Changed,
reordered or cut-off data is refused. The file key is stored in the database, encrypted with a key
derived from `data_key`.

### Keep the data key safe

- **Without `data_key` encrypted files cannot be recovered by anyone.** Back it up, apart from the
  files. FileLine writes an error to the log at start-up when the key does not fit.
- By default the key is in `data/config.json`. That protects files on S3, on another disk, in backups
  of the upload directory. It does **not** help against somebody who gets the whole machine or `data/`
  as well. For that, pass the same key as
  `FL_DATA_KEY` from a secret store and remove `data_key` from the file. FileLine does not write it back.
- There is no key rotation yet: never change `data_key` while encrypted files or 2FA secrets exist.

### What it does not cover

The database holds file names, sizes, owners and statistics in plain text; use disk encryption (LUKS)
if that matters. The server can read every file, because it decrypts them for downloads and previews.
This is not end-to-end encryption: that would need the key in every link and would end previews,
embeds and direct links.

## Post-quantum TLS

With `ssl` on, FileLine offers the hybrid key exchanges X25519MLKEM768, SecP256r1MLKEM768 and
SecP384r1MLKEM1024 to TLS 1.3 clients. Traffic recorded today then stays secret even if a quantum
computer breaks elliptic curves later. Older clients fall back to X25519 or P-256; TLS 1.1 and older
are refused. Certificates are still classical, as public authorities do not issue post-quantum ones.

Behind a reverse proxy the proxy decides:

- **Caddy** 2.10 and later has it on by default.
- **Nginx** has it on by default when it uses OpenSSL 3.5 or later, unless `ssl_ecdh_curve` is set.
  Remove that line or add `X25519MLKEM768` to it.

Check with OpenSSL 3.5 or later:

```bash
openssl s_client -connect files.example.com:443 </dev/null 2>/dev/null | grep "group"
# Negotiated TLS1.3 group: X25519MLKEM768
```

## Checklist

- Use HTTPS, and enable 2FA or a passkey for every admin.
- Behind a proxy set `reverse_proxy` and `trusted_proxies`. Without the latter everybody shares the
  proxy's address, and one person's failed logins block all.
- Mark confidential files as private. Links of public files are derived from the file name and can be
  guessed; imported files are public. A file made private may stay in caches for up to an hour.
- PostgreSQL over a network: set `postgres_tls` and `sslmode=verify-full` in `postgres_url`.
  `sslmode=require` encrypts, but does not check whom it talks to.
- Keep `data/` readable by the service user only, and back it up.
