#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
image_name=${MIRRORVAULT_ENTRYPOINT_TEST_IMAGE:-mirrorvault-entrypoint-test}

docker build --quiet --tag "$image_name" "$repo_root" >/dev/null

if ! docker run --rm "$image_name" sh -c 'test "$(id -u)" -ne 0' >/dev/null 2>&1; then
    echo "Default PUID/PGID unexpectedly started as root." >&2
    exit 1
fi

assert_rejected() {
    variable_name=$1
    variable_value=$2
    if docker run --rm \
        --env "PUID=1000" \
        --env "PGID=1000" \
        --env "$variable_name=$variable_value" \
        "$image_name" true >/tmp/mirrorvault-entrypoint-test.out 2>&1; then
        echo "$variable_name=$variable_value unexpectedly allowed root execution." >&2
        rm -f /tmp/mirrorvault-entrypoint-test.out
        exit 1
    fi
}

assert_rejected PUID 0
assert_rejected PGID 0

rm -f /tmp/mirrorvault-entrypoint-test.out
echo "Docker entrypoint root execution checks passed."
