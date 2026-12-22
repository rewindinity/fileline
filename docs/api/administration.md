# Administration

Session required. Pages under `/settings` are shown to every user, but only the parts allowed for
their role; endpoints marked **admin** reject subusers.

## Settings pages (`GET`)

`/settings`, `/settings/appearance`, `/settings/embed`, `/settings/storage` (**admin**),
`/settings/subusers` (**admin**). All accept `?success=` and `?error=` messages.

## `POST /settings/action/{action}`

Form posts from the settings pages; each redirects back with a message.

| `action` | Who | Fields |
|---|---|---|
| `appearance` | everyone (global fields: admin) | `theme`, `language`, `accent`, `use_global_accent`, `custom_accent_hex`; admin: `global_theme`, `global_language`, `block_indexing`, `gzip_enabled`, `minify_responses`, `custom_logo_file` (multipart, max 5 MB) |
| `embed` | everyone | `embed_enabled`, `embed_social`, `embed_direct`, `embed_color`, `embed_use_accent`, `embed_site_name`, `embed_custom_text`, `embed_show_title`, `embed_show_size`, `embed_show_date`, `embed_show_author` |
| `password` | everyone | `current_password`, `new_password` |
| `storage` | **admin** | `storage_type`, `local_path`, `s3_*`, `drives_json`, `default_drive_id`, `max_upload_size_mb`, `chunk_threshold_mb`, `chunk_size_mb`; `encrypt_files` (`on`) counts only together with `encryption_settings_present=1`, `random_links` (`on`) only with `link_settings_present=1` |
| `network` | **admin** | `domain`, `reverse_proxy`, `trusted_proxies` |
| `indexing` | **admin** | `block_indexing` |
| `compression` | **admin** | `gzip_enabled`, `minify_responses` |

`POST /settings/appearance/remove_logo` (**admin**) restores the default logo.

## Users (**admin**)

| Endpoint | Fields |
|---|---|
| `POST /settings/users/add` | `new_username`, `new_password`, `new_quota` (MB, `0` = unlimited) |
| `POST /settings/users/delete` | `username` |
| `POST /settings/users/quota` | `username`, `quota_mb` |
| `POST /settings/data_key` | `current_password` or `totp_code`. Admin only. Replaces `data_key`, see [security.md](../security.md#changing-the-data-key) |

## Storage tools (**admin**, JSON)

### `GET /api/admin/storage/scan?drive_id={id}`

Lists objects on a drive (or every listable drive when `drive_id` is empty) that are not in the
database:

```json
{"success": true, "files": [{"drive_id": "r2_cold", "drive_name": "R2", "drive_type": "s3", "key": "old/report.pdf", "size": 48213, "formatted_size": "47.1 KB"}]}
```

### `POST /api/admin/storage/import`

`{"files": [{"drive_id": "r2_cold", "key": "old/report.pdf"}]}` (max 1 MB). Creates records for
those objects, owned by the admin. Answer: `{"success": true, "imported": 1, "failed": 0, "errors": []}`.

### `POST /api/admin/storage/test_s3`

Tests S3 credentials before saving them:

```json
{"drive_id": "", "s3_endpoint": "https://...", "s3_region": "auto", "s3_bucket": "b", "s3_access_key": "...", "s3_secret_key": "...", "s3_protocol": "https", "s3_skip_ssl_verify": false}
```

An empty `s3_secret_key` with a `drive_id` reuses the saved secret. Answer:
`{"success": true, "message": "..."}` or `400 {"success": false, "error": "..."}`.
