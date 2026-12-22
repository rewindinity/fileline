# Deployment

FileLine is one program with everything (HTML, CSS, fonts, translations) built in. Pick one way to
run it, then put it behind HTTPS. First-time setup in the browser is described in
[getting-started.md](getting-started.md#web-setup-wizard).

| Method | Best for |
|---|---|
| [Docker Compose](#running-with-docker-compose-recommended) | Most servers; easiest updates |
| [systemd](#running-with-systemd-linux-service) | Linux servers without Docker |
| [Standalone binary](#running-as-standalone-binary) | Trying it out, Windows, macOS |

## Running with Docker Compose (Recommended)

Docker Compose is the easiest and quickest way to deploy FileLine.

### 1. Create `docker-compose.yml`

The [`docker-compose.yml`](../docker-compose.yml) in this repository is a hardened version of the
example below (dropped capabilities, `no-new-privileges`, optional `PUID`/`PGID`); prefer it.

```yaml
services:
  fileline:
    image: ghcr.io/rewindinity/fileline:latest
    container_name: fileline
    restart: unless-stopped
    ports:
      - "8080:8080"
    volumes:
      - ./data:/app/data
      - ./uploads:/app/uploads
      - ./chunks:/app/chunks
```

### 2. Start the Service

```bash
docker compose up -d
```

### 3. Retrieve Your Setup Token

Check the container logs to find the one-time setup token:

```bash
docker compose logs -f
```

Navigate to `http://<SERVER_IP>:8080/setup` to finish onboarding.

## Running with Systemd (Linux Service)

The installer does every step below for you when run as root
(`curl -fsSL https://sh.rewindinity.dev/fileline.sh | sudo bash`). The manual steps are here so
you know what it does.

For bare-metal servers or Linux VPS instances, running FileLine as a standard systemd service is straightforward.

### 1. Create a System User & Directories

```bash
# Create a dedicated system user
sudo useradd -r -s /usr/sbin/nologin -d /var/lib/fileline fileline

# Create application directories
sudo mkdir -p /var/lib/fileline/data /var/lib/fileline/uploads /var/lib/fileline/chunks
sudo chown -R fileline:fileline /var/lib/fileline

# Place the binary (or use the installer, which does all of this: see getting-started.md)
sudo cp fileline /usr/local/bin/fileline
sudo chmod 755 /usr/local/bin/fileline
```

### 2. Create the Service File

Create `/etc/systemd/system/fileline.service`:

```ini
[Unit]
Description=FileLine File Sharing Service
After=network.target

[Service]
Type=simple
User=fileline
Group=fileline
WorkingDirectory=/var/lib/fileline
ExecStart=/usr/local/bin/fileline -config /var/lib/fileline/data/config.json
Restart=always
RestartSec=5s
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/fileline
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictSUIDSGID=true
LockPersonality=true
UMask=0077

[Install]
WantedBy=multi-user.target
```

`ProtectSystem=strict` makes everything outside `/var/lib/fileline` read-only. For a local drive or
`chunks_dir` somewhere else, add its directory to `ReadWritePaths=` (`sudo systemctl edit fileline`).
To listen on a port below 1024, add `AmbientCapabilities=CAP_NET_BIND_SERVICE`.

### 3. Enable and Start

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now fileline
```

Check the logs to grab your one-time setup token:

```bash
journalctl -u fileline -f
```

## Running as Standalone Binary

For local testing or quick evaluation:

```bash
# 1. Download release binary (Linux x86_64 example)
curl -LO https://github.com/rewindinity/fileline/releases/latest/download/fileline-linux-x86_64
chmod +x fileline-linux-x86_64
mv fileline-linux-x86_64 fileline

# 2. Run
./fileline
```

FileLine will automatically generate default directories, encryption keys, and print the setup URL to your console.

## Reverse Proxy (HTTPS)

When exposing FileLine to the internet, putting it behind a reverse proxy provides HTTPS encryption.

### Option A: Caddy

Caddy automatically provisions and renews SSL certificates:

```caddy
files.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

In `data/config.json`:

```json
{
  "domain": "files.example.com",
  "reverse_proxy": true,
  "trusted_proxies": ["127.0.0.1/32"]
}
```

### Option B: Nginx

```nginx
server {
    listen 80;
    server_name files.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name files.example.com;

    ssl_certificate /etc/letsencrypt/live/files.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/files.example.com/privkey.pem;

    client_max_body_size 0;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;

        # Disable buffering for chunked streaming
        proxy_request_buffering off;
        proxy_buffering off;
    }
}
```

## Updating

| Method | Update |
|---|---|
| Docker Compose | `docker compose pull && docker compose up -d` |
| Installer (systemd) | `curl -fsSL https://sh.rewindinity.dev/fileline.sh \| sudo bash -s -- update` (restarts the service), or `sudo ./update.sh` from a release |
| By hand | replace the binary, then `sudo systemctl restart fileline` |

Database migrations run automatically at start-up. Back up `data/` (configuration, keys and the
SQLite database) and your upload storage before major updates.

**Containers from v2.0.0 or older:** the image now starts as root to fix the owner of the mounted
directories and then switches to `PUID:PGID` (default 65532, as before). If you drop all capabilities or
forbid root, either add the capabilities listed in [`docker-compose.yml`](../docker-compose.yml) or set
`user: "65532:65532"`; the directories must then belong to that user already.

## Backups

| What | Where (Docker / systemd) |
|---|---|
| Configuration, JWT and data keys, SQLite database | `./data` / `/var/lib/fileline/data` |
| Uploaded files (local storage) | `./uploads` / `/var/lib/fileline/uploads` |
| PostgreSQL database (if used) | your PostgreSQL backups |
| S3 drives | your bucket's versioning or replication |

`chunks/` holds unfinished uploads only and does not need a backup. Keep `data/config.json` secret:
it contains the keys that sign sessions and encrypt 2FA secrets and, with `encrypt_files`, your files.
**Without `data_key`, encrypted files are lost**, so keep a copy of it apart from the file backups.
