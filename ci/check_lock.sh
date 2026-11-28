#!/usr/bin/env bash
# Fail unless each lock file still matches the file it was compiled from.
# usage: bash ci/check_lock.sh PATH_TO_UV
#
# Each lock is compiled afresh with its own pins as constraints, so a new release
# upstream changes nothing, while a changed requirement or an edited hash does.
set -euo pipefail

uv=$1
cd "$(dirname "$0")/.."
work=$(mktemp -d)
status=0

check() { # source lock [extra constraint]
    local source=$1 lock=$2 name pins
    name=$(basename "$lock")
    pins="$work/$name.pins"
    grep -oE '^[A-Za-z0-9_.-]+==[^ ;\\]+' "$lock" >"$pins"
    local extra=()
    if [ -n "${3:-}" ]; then extra=(--constraint "$3"); fi
    if ! "$uv" pip compile --no-config --quiet --generate-hashes --only-binary :all: \
        --python-version 3.11 --python-platform x86_64-manylinux_2_28 --no-header \
        --constraint "$pins" "${extra[@]}" "$source" --output-file "$work/$name"; then
        echo "$lock: $source cannot be resolved with the locked versions" >&2
        status=1
    elif ! diff <(grep -vE '^[[:space:]]*#' "$lock") <(grep -vE '^[[:space:]]*#' "$work/$name"); then
        echo "$lock does not match $source: recompile it (see README.md)" >&2
        status=1
    else
        echo "$lock matches $source"
    fi
}

check requirements.txt ci/requirements.lock
check ci/tools.in ci/tools.lock ci/requirements.lock
check ci/bootstrap.in ci/bootstrap.lock
exit "$status"
