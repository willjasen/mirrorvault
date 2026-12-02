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

chown "$uid:$gid" /state /run/mirrorvault /tmp
if ! chown "$uid:$gid" /exports 2>/dev/null && ! gosu "$uid:$gid" test -w /exports; then
    echo "The backup directory is not writable by PUID:PGID." >&2
    exit 1
fi

exec gosu "$uid:$gid" "$@"
