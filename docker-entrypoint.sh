#!/bin/sh
set -e

PUID="${PUID:-65532}"
PGID="${PGID:-65532}"

# "docker run IMAGE -envonly" and "command: [-envonly]": flags are for FileLine.
if [ $# -eq 0 ] || [ "${1#-}" != "$1" ]; then set -- fileline "$@"; fi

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
    if ! su-exec "$PUID:$PGID" true 2>/dev/null; then
        echo "error: cannot switch to user $PUID:$PGID. Add the capabilities SETUID and SETGID, or start the container as that user (user: \"$PUID:$PGID\")." >&2
        exit 1
    fi
    exec su-exec "$PUID:$PGID" "$@"
fi

if [ "$1" = "fileline" ]; then shift; set -- /usr/local/bin/fileline "$@"; fi
exec "$@"
