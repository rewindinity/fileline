# Uploads

Session required. Quotas (per user) and `max_upload_size_mb` apply to both methods.

## `POST /upload`: single request

`multipart/form-data` with `file` and the optional fields `custom_name`, `url_path`,
`is_private` (`on`), `stats_enabled` (`on`), `drive_id`. Answers with a redirect to the dashboard.
`413` when too large, `409` when `url_path` is taken, `403` when the quota or drive is not allowed.

The browser switches to chunked uploads for files larger than `chunk_threshold_mb`.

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
  "drive_id": ""
}
```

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
file. Answer: `{"success": true}`. `409` if the requested `url_path` was taken meanwhile.
