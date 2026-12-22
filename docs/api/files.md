# Files

Session required. Users see their own files; admins see everyone's.

| Endpoint | What it does |
|---|---|
| `GET /` | Dashboard (upload form, recent files, usage). Redirects to `/setup` or `/login` when needed |
| `GET /files?q=&filter=&cursor=` | File list: `q` searches names, `cursor` pages; admins choose `filter=own` (default) or `filter=others` |
| `GET /edit?id={id}` | Edit page for one file |
| `POST /edit?id={id}` | Save: `custom_name`, `url_path`, `is_private` (`on`), `stats_enabled` (`on`), the [link settings](uploads.md#link-settings), `remove_link_password` (`on`), `reset_downloads` (`on`), or `action=reset_stats`. `409` if `url_path` is taken. Link settings that are not sent stay as they are |
| `POST /delete` | Form field `id`. Deletes the record and the stored object. `302`/`303` back to the list |
| `GET /api/files/stats?id={id}` | Read statistics as JSON (below) |
| `/api/files`, `/api/files/{id}` | JSON API for scripts (below) |

## `/api/files`: JSON API

For scripts, with an [API token](README.md#api-tokens); a session works too. Without either the answer
is `401`. Errors have a plain-text body.

| Endpoint | What it does |
|---|---|
| `GET /api/files?q=&limit=&cursor=` | Your files, newest first: `{"files": [...], "next_cursor": "..."}`. `limit` is 1 to 200 (default 50); `next_cursor` is empty on the last page |
| `POST /api/files` | Upload in one request, same form fields as [`POST /upload`](uploads.md). `201` with the file |
| `GET /api/files/{id}` | One file |
| `PATCH /api/files/{id}` | Changes only the fields that are sent. `200` with the file, `409` if `url_path` is taken |
| `DELETE /api/files/{id}` | Deletes the file. `204` |

Files of other users answer `404`; an admin's session, but not an admin's token, can open them by `id`.

```json
{
  "id": 42, "name": "report.pdf", "original_name": "report.pdf", "custom_name": "",
  "url": "https://files.example.com/f/report.pdf", "url_path": "report.pdf",
  "size": 48213, "uploaded_at": "2026-12-20T18:04:11Z",
  "is_private": false, "stats_enabled": false, "has_password": false,
  "expires_at": null, "max_downloads": 0, "download_count": 0, "delete_on_expiry": false
}
```

`PATCH` takes JSON with `custom_name`, `url_path`, `is_private`, `stats_enabled`, `reset_stats`,
`reset_downloads`, `remove_link_password` and the [link settings](uploads.md#link-settings).
`"random_url": true` without `url_path` gives the file a new random link. Unknown fields answer `400`.

## `GET /api/files/stats`

```json
{
  "id": 42,
  "name": "video.mp4",
  "url_path": "video.mp4",
  "stats_enabled": true,
  "total_reads": 120,
  "reads_24h": 7,
  "last_read_at": "2026-12-20T18:04:11Z",
  "last_read_formatted": "Dec 20, 2026 18:04",
  "mobile":  {"count": 50, "percentage": 41.7},
  "pc":      {"count": 60, "percentage": 50.0},
  "tablet":  {"count": 2,  "percentage": 1.7},
  "bots":    {"count": 8,  "percentage": 6.6},
  "unknown": {"count": 0,  "percentage": 0}
}
```

`400` bad id, `403` not your file, `404` no such file.

## URL paths

`url_path` is the part after `/f/`: 1 to 128 characters from `A-Z a-z 0-9 . _ ~ -`. When you do
not choose one, it is made from the file name, with a random suffix if that path is taken. With
`random_url` or the `random_links` setting it is 20 random characters instead.
