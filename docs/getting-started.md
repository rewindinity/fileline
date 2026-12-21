# Getting started

FileLine is a single program. You need a machine that stays on (a VPS, a home server, a NAS) and,
for sharing on the internet, a domain name pointing to it.

## Choose how to install

| You have | Use |
|---|---|
| Docker | [Docker Compose](deployment.md#running-with-docker-compose-recommended), the easiest to update |
| A Linux server without Docker | the installer below (sets up a systemd service) |
| macOS, Windows, or you just want to try it | a [standalone binary](deployment.md#running-as-standalone-binary) |

## The installer (Linux and macOS)

```sh
curl -fsSL https://sh.rewindinity.dev/fileline.sh | sudo bash   # as root: binary + systemd service
curl -fsSL https://sh.rewindinity.dev/fileline.sh | bash        # as a user: binary in ~/.local/bin
```

It shows a menu (install, update, uninstall), downloads the release for your system, verifies its
SHA-256 checksum against the release's `SHA256SUMS`, and installs it. Run as root on Linux with
systemd it also:

1. creates the system user `fileline` and `/var/lib/fileline/{data,uploads,chunks}`;
2. writes `/etc/systemd/system/fileline.service` (only if it does not exist yet) and starts it.

Updating restarts the service; uninstalling removes the binary and the service but keeps
`/var/lib/fileline`. The same scripts are attached to every release as `install.sh` and
`update.sh`, so you do not depend on `sh.rewindinity.dev`:

```sh
./install.sh --yes                 # latest, no questions
./install.sh --version v1.2.0      # a specific release
./install.sh uninstall
./update.sh                        # update if a newer release exists
```

## Release files

| System | File |
|---|---|
| Linux x86_64 / arm64 | `fileline-linux-x86_64`, `fileline-linux-arm64` |
| macOS (Apple Silicon) | `fileline-macos-arm64` |
| Windows x86_64 | `fileline-windows-x86_64.exe` (no installer: download and run) |
| Docker | `ghcr.io/rewindinity/fileline:latest` (linux/amd64, linux/arm64) |

## Web Setup Wizard

Once FileLine is started (via Docker, Systemd, or binary):

1. Open `http://localhost:8080/setup` (or `http://<YOUR_SERVER_IP>:8080/setup`).
2. Paste the **One-time setup token** printed in your console or container logs.
3. Choose your database (**SQLite** is ready out of the box; PostgreSQL is also supported).
4. Select your storage type (**Local Disk** or S3 Object Storage).
5. Set your administrator username and password, then click **Complete Setup**.
6. Done! Log in and start sharing files.

The setup token is printed once at start-up so that nobody else can claim a fresh server before
you do. Next steps: set your domain and HTTPS ([deployment.md](deployment.md#reverse-proxy-https)),
then adjust settings in **Settings** or in [`config.json`](configuration.md).
