#!/bin/sh
set -e

PUID="${PUID:-65532}"
PGID="${PGID:-65532}"

if [ "$(id -u)" = "0" ]; then
    for d in /app/data /app/uploads /app/chunks; do
        mkdir -p "$d"
        # Only fix ownership when the top-level dir differs (avoids slow recursive chown on big volumes)
        if [ "$(stat -c %u:%g "$d")" != "$PUID:$PGID" ]; then
            chown -R "$PUID:$PGID" "$d" 2>/dev/null || echo "warning: could not chown $d" >&2
        fi
        chmod 0750 "$d" 2>/dev/null || true
    done
    if [ "$1" = "fileline" ]; then shift; set -- /usr/local/bin/fileline "$@"; fi
    exec su-exec "$PUID:$PGID" "$@"
fi

if [ "$1" = "fileline" ]; then shift; set -- /usr/local/bin/fileline "$@"; fi
exec "$@"
