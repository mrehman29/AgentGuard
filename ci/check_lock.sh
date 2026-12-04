#!/usr/bin/env bash
# Fail unless each lock file still matches the file it was compiled from.
# usage: bash ci/check_lock.sh PATH_TO_UV
#
# Each lock is compiled afresh with its own pins as constraints. Then:
#   - every line but the hashes must be the same: a changed requirement fails;
#   - every committed hash must be among the fresh ones, those of the files the index
#     has for that pin: an edited or foreign hash fails.
# A new release upstream, or a file added to a pinned release, changes nothing.
set -euo pipefail

uv=$1
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0

# A hash on its own line, as uv writes it. Anything else counts as a requirement line.
hash_line='^    --hash=sha256:[0-9a-f]{64}( \\)?$'

requirements() { # lock: its lines without comments, hashes and continuation marks
    grep -vE '^[[:space:]]*#' "$1" | grep -vE "$hash_line" | sed -E 's/[[:space:]]*\\$//'
}

hashes() { # lock: one "name==version hash" line for each hash
    awk '/^[A-Za-z0-9]/ { pin = $1 } /^    --hash=sha256:/ { print pin, $1 }' "$1" | LC_ALL=C sort -u
}

check() { # source lock [extra constraint]
    local source=$1 lock=$2 name pins
    name=${lock//\//_}
    pins="$work/$name.pins"
    grep -oE '^[A-Za-z0-9_.-]+==[^ ;\\]+' "$lock" >"$pins"
    local extra=()
    if [ -n "${3:-}" ]; then extra=(--constraint "$3"); fi
    if ! "$uv" pip compile --no-config --quiet --generate-hashes --only-binary :all: \
        --python-version 3.11 --python-platform x86_64-manylinux_2_28 --no-header \
        --constraint "$pins" "${extra[@]}" "$source" --output-file "$work/$name"; then
        echo "$lock: $source cannot be resolved with the locked versions" >&2
        status=1
    elif ! diff <(requirements "$lock") <(requirements "$work/$name"); then
        echo "$lock does not match $source: recompile it (see README.md)" >&2
        status=1
    elif ! hashes "$lock" >"$work/$name.old" || ! hashes "$work/$name" >"$work/$name.new" ||
        [ ! -s "$work/$name.old" ]; then
        echo "$lock: cannot read the hashes" >&2
        status=1
    elif [ -n "$(LC_ALL=C comm -23 "$work/$name.old" "$work/$name.new")" ]; then
        LC_ALL=C comm -23 "$work/$name.old" "$work/$name.new"
        echo "$lock has hashes that the index does not list for $source (see README.md)" >&2
        status=1
    else
        echo "$lock matches $source"
    fi
}

check requirements.txt ci/requirements.lock
check ci/tools.in ci/tools.lock ci/requirements.lock
check ci/bootstrap.in ci/bootstrap.lock
# The images' locks, held to the versions that the tests ran with.
check requirements-runtime.in requirements-runtime.lock ci/requirements.lock
check sandbox/requirements.txt sandbox/requirements.lock ci/requirements.lock
exit "$status"
