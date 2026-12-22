# Public endpoints

No session needed.

## `GET /f/{path}`: a shared file

| Query | Meaning |
|---|---|
| (none) | HTML preview page with Open Graph / Twitter / oEmbed tags (embeds in Discord, X, Telegram) |
| `raw=1` | The file itself, inline, with `Range` support (`206 Partial Content`), `ETag`/`Last-Modified` (`304`) |
| `download=1` | The file as an attachment (`Content-Disposition: attachment`) |

Also `HEAD`, and `OPTIONS` for CORS preflight (`Access-Control-Allow-Origin: *`, so players and
embeds on other sites can stream public files). Private files answer `404` unless the request
carries the owner's or an admin's session. S3 drives may redirect (`302`) to a short-lived
presigned URL. A read is counted when the file has statistics enabled.

## `GET /oembed?f={path}`

[oEmbed](https://oembed.com) JSON for a public file (`f` is the part after `/f/`):

```json
{"version": "1.0", "type": "rich", "title": "video.mp4", "provider_name": "FileLine", "provider_url": "https://files.example.com"}
```

## `GET /health`

`200 {"status": "ok"}` when the server and database respond; `503` otherwise. Used by Docker's
`HEALTHCHECK` through `fileline -healthcheck`.

## Other

| Endpoint | Returns |
|---|---|
| `GET /robots.txt` | Disallow everything when `block_indexing` is on |
| `GET /logo`, `GET /favicon.ico` | The custom logo, or the default one (revalidated on every use, `304` on `If-None-Match`) |
| `GET /static/{file}` | Embedded CSS, fonts, icons and scripts (cached, `304` on `If-None-Match`) |
