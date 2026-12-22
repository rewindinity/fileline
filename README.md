# FileLine

<p align="center">
  <img src="web/static/logo.svg" alt="FileLine Logo" width="120" height="120">
</p>

<p align="center">
  <strong>Fast, self-hosted, secure file sharing platform built with Go.</strong>
</p>

<p align="center">
  <a href="https://github.com/rewindinity/fileline/actions/workflows/ci.yml"><img src="https://github.com/rewindinity/fileline/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
</p>

FileLine is a file sharing server you run yourself. Upload a file in the browser, get a short link,
and share it: links show rich previews in Discord, X and Telegram, private files stay private, and
you can add users with their own storage quotas.

## Features

- **🚀 Single Static Binary**: Zero runtime dependencies. HTML, CSS, JavaScript, and fonts are compiled directly into the binary via `embed.FS`.
- **⚡ 3-Minute Web Setup Wizard**: No manual configuration files required on first boot. Configure everything right from your browser.
- **🔒 Secure Authentication**: Hardware Passkeys (**WebAuthn / FIDO2**), **TOTP 2FA** (Google Authenticator, Bitwarden), and emergency recovery codes.
- **⏳ Protected Links**: Give a link a password, an expiry date or a download limit, delete the file when it ends, and use random addresses that cannot be guessed.
- **🤖 API Tokens**: Upload, list, edit and delete files from scripts with tokens limited to what they need ([docs/api](docs/api/README.md#api-tokens)).
- **🛡️ Optional Encryption at Rest**: AES-256-GCM encryption of uploaded files on local and S3 drives with a data key you can change, off by default ([docs/security.md](docs/security.md)).
- **⚛️ Post-Quantum TLS**: the built-in HTTPS listener negotiates hybrid ML-KEM key exchange with browsers that support it.
- **📦 Dual Database Support**: Embedded **SQLite** with Write-Ahead Logging (zero setup) or production **PostgreSQL**.
- **📁 Flexible Storage**: Store files locally or connect to S3-compatible cloud storage (**Cloudflare R2**, **MinIO**, **AWS S3**, **Wasabi**, **Backblaze B2**).
- **🧩 Resumable Chunked Uploads**: Transfer multi-gigabyte files reliably with client-side chunking without browser or server memory bloat.
- **👥 Multi-User & Quotas**: Create subuser accounts with custom storage quotas and drive permissions.
- **🎨 Rich Media Embeds**: Shareable links generate rich preview cards for Discord, Twitter/X, and Telegram with customizable themes and accents.
- **🛡️ Bot Privacy Protection**: Automatic bot indexing defense (`noindex, nofollow`, `robots.txt`) to keep shares private.

## Quick start

**Docker Compose** (any OS with Docker):

```sh
curl -fsSLO https://raw.githubusercontent.com/rewindinity/fileline/main/docker-compose.yml
docker compose up -d
docker compose logs fileline   # copy the one-time setup token
```

**Linux server without Docker** (installs the binary and, as root, a systemd service):

```sh
curl -fsSL https://sh.rewindinity.dev/fileline.sh | sudo bash
journalctl -u fileline -n 50   # copy the one-time setup token
```

Then open `http://<server>:8080/setup`, paste the token and follow the wizard. Before you share
links on the internet, put FileLine behind HTTPS: [docs/deployment.md](docs/deployment.md#reverse-proxy-https).

## Documentation

| Document | For |
|---|---|
| [docs/getting-started.md](docs/getting-started.md) | Installing and the first-run setup wizard |
| [docs/deployment.md](docs/deployment.md) | Docker, systemd, standalone, HTTPS reverse proxy, updates, backups |
| [docs/configuration.md](docs/configuration.md) | `config.json`, environment variables, command-line flags, S3, PostgreSQL |
| [docs/api/](docs/api/README.md) | HTTP endpoints by category, and the full [OpenAPI spec](docs/api/openapi.yaml) |
| [docs/security.md](docs/security.md) | Encryption of stored files, post-quantum TLS, hardening checklist |
| [docs/architecture.md](docs/architecture.md) | How the code is organised, storage, security model |
| [docs/development.md](docs/development.md) | Building, testing, releasing |
| [AGENTS.md](AGENTS.md) | Instructions for code agents |

## License

MIT, see [LICENSE](LICENSE).
