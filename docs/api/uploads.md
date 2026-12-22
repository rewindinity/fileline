# Uploads

Session or an [API token](README.md#api-tokens) with `upload` required (`POST /upload` is for the
browser; scripts use [`POST /api/files`](files.md#apifiles-json-api)). Quotas (per user) and `max_upload_size_mb` apply to both methods.

## `POST /upload`: single request

`multipart/form-data` with `file` and the optional fields `custom_name`, `url_path`,
`is_private` (`on`), `stats_enabled` (`on`), `drive_id` and the [link settings](#link-settings).
Answers with a redirect to the dashboard.
`413` when too large, `409` when `url_path` is taken, `403` when the quota or drive is not allowed.

The browser switches to chunked uploads for files larger than `chunk_threshold_mb`.

## Link settings

| Field | Meaning |
|---|---|
| `expires_in` | Seconds until the link expires, counted from the end of the upload: 60 to 10 years, `0` for never |
| `max_downloads` | How many visitors can get the file, `0` for unlimited |
| `link_password` | Password for visitors, 8 to 72 characters. Only a bcrypt hash is stored |
| `delete_on_expiry` | Delete the file when the link expires or reaches its limit (`on`/`off` in forms, a boolean in JSON) |
| `random_url` | Random link when `url_path` is empty (`on`/`off` or a boolean). Default: the `random_links` setting |

Invalid values answer `400`.

## Chunked uploads

### `POST /api/upload/init`

```json
{
  "file_name": "video.mp4",
  "total_size": 31457280,
  "total_chunks": 3,
  "is_private": false,
  "stats_enabled": true,
  "custom_name": "",
  "url_path": "",
  "drive_id": "",
  "expires_in": 604800,
  "max_downloads": 0,
  "link_password": "",
  "delete_on_expiry": false,
  "random_url": true
}
```

The last five are the optional [link settings](#link-settings).

`total_chunks` must equal `ceil(total_size / chunk_size)`, where the chunk size is
`chunk_size_mb` (default 10 MB), and be at most 10,000. Answer: `{"upload_id": "..."}`.
A user can have 5 uploads in progress; unfinished uploads expire after an hour. Errors: `400`
(invalid values), `403` (quota, drive), `409` (`url_path` taken), `413` (file too large), `429`
(too many uploads in progress).

### `POST /api/upload/chunk`

`multipart/form-data` with the fields `upload_id`, `chunk_index` (0-based) and the part `chunk`
(send the two fields before `chunk`, or pass them as query parameters). Every chunk must have exactly the
chunk size, the last one the rest of the file (`413`/`400` otherwise). Answer: `{"success": true}`. Sending the same index again replaces
it, so a failed chunk can be retried. Chunks can be sent in any order and in parallel; the browser
sends up to three at a time on fast connections.

### `POST /api/upload/complete`

`{"upload_id": "..."}`. Checks that every chunk arrived and the size matches, then stores the
file. Answer: `{"success": true, "file": {...}}` with the file as in
[`/api/files`](files.md#apifiles-json-api). `409` if the requested `url_path` was taken meanwhile.
