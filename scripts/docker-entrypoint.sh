#!/bin/sh
set -eu

uid="${PUID:-1000}"
gid="${PGID:-1000}"
case "$uid" in
    ""|*[!0-9]*)
        echo "PUID and PGID must be numeric." >&2
        exit 1
        ;;
esac
case "$gid" in
    ""|*[!0-9]*)
        echo "PUID and PGID must be numeric." >&2
        exit 1
        ;;
esac
if [ "$uid" -eq 0 ]; then
    echo "PUID must not be 0; the container must run as a non-root user." >&2
    exit 1
fi
if [ "$gid" -eq 0 ]; then
    echo "PGID must not be 0; the container must run as a non-root group." >&2
    exit 1
fi

chown "$uid:$gid" /state /run/mirrorvault /tmp
if ! chown "$uid:$gid" /exports 2>/dev/null && ! gosu "$uid:$gid" test -w /exports; then
    echo "The backup directory is not writable by PUID:PGID." >&2
    exit 1
fi

exec gosu "$uid:$gid" "$@"
