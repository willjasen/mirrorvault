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

if [ "$(id -u)" -ne "$uid" ] || [ "$(id -g)" -ne "$gid" ]; then
    echo "PUID/PGID must match the non-root Docker user." >&2
    exit 1
fi
if [ "$(id -u)" -eq 0 ]; then
    echo "The container must run as a non-root user." >&2
    exit 1
fi

exec "$@"
