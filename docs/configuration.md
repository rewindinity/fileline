# Configuration

FileLine resolves its configuration from `data/config.json` (or via `-config <path>` / `FL_CONFIG_PATH`). Most settings can be adjusted through the web admin panel under **Settings**, or configured directly in the JSON file or via environment variables.

## Basic `config.json`

For most standalone or single-user instances:

```json
{
  "port": 8080,
  "domain": "files.example.com",
  "storage_type": "local",
  "local_storage_path": "./uploads",
  "chunks_dir": "./chunks",
  "max_upload_size_mb": 2048,
  "theme": "dark-blue",
  "accent": "blue",
  "default_language": "en"
}
```

## Advanced `config.json`

For production environments, reverse proxies, S3 cloud storage, multi-drive arrays, and performance tuning:

```json
{
  "db_type": "sqlite",
  "sqlite_url": "data/database.sqlite",
  "postgres_url": "",
  "port": 8080,
  "domain": "files.example.com",
  "ssl": false,
  "ssl_cert_path": "",
  "ssl_key_path": "",
  "reverse_proxy": true,
  "trusted_proxies": ["127.0.0.1/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
  "allow_insecure_http_dev": false,
  "storage_type": "local",
  "local_storage_path": "./uploads",
  "chunks_dir": "./chunks",
  "max_upload_size_mb": 4096,
  "chunk_threshold_mb": 50,
  "chunk_size_mb": 10,
  "encrypt_files": false,
  "random_links": false,
  "s3_endpoint": "",
  "s3_region": "",
  "s3_bucket": "",
  "s3_access_key": "",
  "s3_secret_key": "",
  "s3_use_ssl": true,
  "drives": [
    {
      "id": "nvme_drive",
      "name": "Fast Local NVMe",
      "type": "local",
      "enabled": true,
      "local_storage_path": "/mnt/nvme/uploads"
    },
    {
      "id": "r2_cold",
      "name": "Cloudflare R2 Cold Storage",
      "type": "s3",
      "enabled": true,
      "s3_endpoint": "https://<ACCOUNT_ID>.r2.cloudflarestorage.com",
      "s3_region": "auto",
      "s3_bucket": "archive-bucket",
      "s3_access_key": "YOUR_R2_KEY",
      "s3_secret_key": "YOUR_R2_SECRET",
      "s3_use_ssl": true
    }
  ],
  "theme": "dark-blue",
  "accent": "blue",
  "custom_accent_hex": "#2563eb",
  "custom_logo": "/static/logo.svg",
  "default_language": "en",
  "block_indexing": true,
  "gzip_enabled": true,
  "minify_responses": true,
  "debug": false
}
```

## Full Configuration Reference

| Parameter            | Type       | Default                  | Description                                                                                          |
| :------------------- | :--------- | :----------------------- | :--------------------------------------------------------------------------------------------------- |
| `db_type`            | `string`   | `"sqlite"`               | Database backend: `"sqlite"` or `"postgres"`. When empty, boots into setup wizard.                   |
| `sqlite_url`         | `string`   | `"data/database.sqlite"` | Path to SQLite database file. Automatically uses WAL mode.                                           |
| `postgres_url`       | `string`   | `""`                     | PostgreSQL connection string (e.g. `postgres://user:pass@host:5432/db?sslmode=disable`).             |
| `port`               | `integer`  | `8080`                   | Port the HTTP(S) server listens on.                                                                  |
| `domain`             | `string`   | `"localhost"`            | Canonical domain or IP. Required for WebAuthn/Passkey registration and share link generation.        |
| `ssl`                | `boolean`  | `false`                  | Built-in TLS 1.2/1.3 with post-quantum key exchange (needs `ssl_cert_path` and `ssl_key_path`).      |
| `ssl_cert_path`      | `string`   | `""`                     | Path to TLS certificate file (`fullchain.pem`).                                                      |
| `ssl_key_path`       | `string`   | `""`                     | Path to TLS private key file (`privkey.pem`).                                                        |
| `reverse_proxy`      | `boolean`  | `false`                  | Enables processing of `X-Forwarded-*` headers when placed behind Caddy, Nginx, or Traefik.           |
| `trusted_proxies`    | `[]string` | `[]`                     | CIDR blocks of trusted reverse proxies. Prevents IP spoofing in brute-force rate limiters.           |
| `storage_type`       | `string`   | `"local"`                | Primary storage backend: `"local"` or `"s3"`.                                                        |
| `local_storage_path` | `string`   | `"./uploads"`            | Directory for stored files (sandboxed with Go 1.24+ `os.Root` to prevent path traversal).            |
| `chunks_dir`         | `string`   | `"./chunks"`             | Directory used for temporary chunk assembly during large uploads.                                    |
| `max_upload_size_mb` | `integer`  | `1024`                   | Maximum upload size in megabytes (`0` for unlimited).                                                |
| `chunk_threshold_mb` | `integer`  | `50`                     | Files larger than this threshold are uploaded in chunks by the browser.                              |
| `chunk_size_mb`      | `integer`  | `10`                     | Size of each upload chunk in megabytes.                                                              |
| `encrypt_files`      | `boolean`  | `false`                  | Encrypts newly uploaded files before they reach a drive. Needs `data_key`. See [security.md](security.md). |
| `random_links`       | `boolean`  | `false`                  | Gives files without a chosen URL path a random link instead of one made from the file name. Existing links do not change. |
| `s3_endpoint`        | `string`   | `""`                     | S3 API endpoint URL (for Cloudflare R2, MinIO, AWS S3, Wasabi, B2).                                  |
| `s3_region`          | `string`   | `""`                     | S3 region (e.g. `auto`, `us-east-1`, `eu-central-1`).                                                |
| `s3_bucket`          | `string`   | `""`                     | S3 bucket name.                                                                                      |
| `s3_access_key`      | `string`   | `""`                     | S3 access key ID.                                                                                    |
| `s3_secret_key`      | `string`   | `""`                     | S3 secret access key.                                                                                |
| `s3_use_ssl`         | `boolean`  | `true`                   | Whether to communicate with S3 over HTTPS.                                                           |
| `drives`             | `[]object` | `[]`                     | Secondary storage drives. Subusers can be allocated to specific drives with quotas.                  |
| `theme`              | `string`   | `"dark-blue"`            | Visual theme: `"dark-blue"`, `"dark"`, `"light"`, `"purple"`, `"emerald"`, `"nord"`.                 |
| `accent`             | `string`   | `"blue"`                 | UI accent color name.                                                                                |
| `custom_accent_hex`  | `string`   | `"#2563eb"`              | Custom HEX accent color code.                                                                        |
| `custom_logo`        | `string`   | `"/static/logo.svg"`     | Path or URL to custom logo image.                                                                    |
| `default_language`   | `string`   | `"en"`                   | Default interface language (`"en"`, `"pl"`, `"de"`, `"fr"`, `"es"`, `"it"`, `"nl"`, `"cz"`, `"sk"`). |
| `block_indexing`     | `boolean`  | `true`                   | Emits `X-Robots-Tag: noindex, nofollow` and serves a restrictive `robots.txt` to block web crawlers. |
| `gzip_enabled`       | `boolean`  | `true`                   | Compresses HTTP responses with gzip.                                                                 |
| `minify_responses`   | `boolean`  | `true`                   | Dynamically minifies HTML, CSS, and JS output for faster loading.                                    |
| `debug`              | `boolean`  | `false`                  | Enables verbose HTTP debug and audit logging.                                                        |

## Environment Variables Matrix

All settings can be overridden via environment variables (or configured purely with env vars using `FL_ENV_ONLY=true`):

| Environment Variable    | Equivalent JSON Key  | Description                                                                |
| :---------------------- | :------------------- | :------------------------------------------------------------------------- |
| `FL_CONFIG_PATH`        | _(none)_             | Custom path to configuration file (default: `data/config.json`)            |
| `FL_ENV_ONLY`           | _(none)_             | When `true`, ignores `config.json` and configures exclusively via env vars |
| `FL_PORT`               | `port`               | HTTP listen port                                                           |
| `FL_DOMAIN`             | `domain`             | Canonical domain name                                                      |
| `FL_DB_TYPE`            | `db_type`            | `"sqlite"` or `"postgres"`                                                 |
| `FL_SQLITE_URL`         | `sqlite_url`         | SQLite database file path                                                  |
| `FL_POSTGRES_URL`       | `postgres_url`       | PostgreSQL connection string                                               |
| `FL_STORAGE_TYPE`       | `storage_type`       | `"local"` or `"s3"`                                                        |
| `FL_LOCAL_STORAGE_PATH` | `local_storage_path` | Local upload storage path                                                  |
| `FL_CHUNKS_DIR`         | `chunks_dir`         | Chunk staging directory                                                    |
| `FL_MAX_UPLOAD_SIZE_MB` | `max_upload_size_mb` | Maximum allowed upload size (MB)                                           |
| `FL_CHUNK_THRESHOLD_MB` | `chunk_threshold_mb` | Chunking threshold (MB)                                                    |
| `FL_CHUNK_SIZE_MB`      | `chunk_size_mb`      | Upload chunk size (MB)                                                     |
| `FL_ENCRYPT_FILES`      | `encrypt_files`      | Encrypt newly uploaded files (`true`/`false`; anything else stops the start) |
| `FL_RANDOM_LINKS`       | `random_links`       | Random links for new files (`true`/`false`) |
| `FL_REVERSE_PROXY`      | `reverse_proxy`      | Enable reverse proxy mode (`true`/`false`)                                 |
| `FL_TRUSTED_PROXIES`    | `trusted_proxies`    | Comma-separated list of trusted proxy CIDRs                                |
| `FL_SSL`                | `ssl`                | Enable built-in TLS (`true`/`false`)                                       |
| `FL_SSL_CERT_PATH`      | `ssl_cert_path`      | TLS certificate path                                                       |
| `FL_SSL_KEY_PATH`       | `ssl_key_path`       | TLS private key path                                                       |
| `FL_JWT_KEY`            | `jwt_key`            | 256-bit secret for signing session JWT tokens                              |
| `FL_DATA_KEY`           | `data_key`           | Secret that encrypts 2FA secrets and file keys. Back it up                 |
| `FL_DATA_KEY_OLD`       | `data_key_old`       | Previous data key, only while [changing it](security.md#changing-the-data-key) |
| `FL_BLOCK_INDEXING`     | `block_indexing`     | Block search engine indexing (`true`/`false`)                              |
| `FL_DEBUG`              | `debug`              | Verbose debug logging (`true`/`false`)                                     |

## CLI Flags

| Flag             | Shorthand   | Description                                                                             |
| :--------------- | :---------- | :-------------------------------------------------------------------------------------- |
| `-config <path>` | `-c <path>` | Path to configuration file (default: `data/config.json`)                                |
| `-envonly`       | `-env-only` | Rely strictly on environment variables, ignoring `config.json`                          |
| `-healthcheck`   | _(none)_    | Queries `/health` and returns exit code `0` (healthy) or `1` (for Docker health checks) |
| `-debug`         | `-d`        | Enable verbose HTTP debug output and security audit logs                                |
| `-version`       | `-v`        | Print the FileLine version and exit                                                     |

## Storage and databases

### S3-Compatible Object Storage

FileLine natively supports S3 providers like Cloudflare R2, MinIO, or AWS S3. You can configure them during the setup wizard or via `config.json`:

```json
{
  "storage_type": "s3",
  "s3_endpoint": "https://<ACCOUNT_ID>.r2.cloudflarestorage.com",
  "s3_region": "auto",
  "s3_bucket": "my-bucket",
  "s3_access_key": "YOUR_ACCESS_KEY",
  "s3_secret_key": "YOUR_SECRET_KEY",
  "s3_use_ssl": true
}
```

### PostgreSQL Database

For larger teams or multi-node setups, FileLine supports PostgreSQL:

```json
{
  "db_type": "postgres",
  "postgres_url": "postgres://user:password@localhost:5432/fileline?sslmode=disable"
}
```

Migrations are executed automatically on application launch.
