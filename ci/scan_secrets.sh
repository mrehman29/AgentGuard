#!/usr/bin/env bash
# Scan the history of HEAD and the checked-out files for secrets. Fails closed.
# usage: bash ci/scan_secrets.sh PATH_TO_GITLEAKS
#
# gitleaks 8.30.1 exits 0 when its git command fails (a bad ref or option) and when
# the directory is missing, so its exit status alone is not proof of a scan. This
# script also rejects any error or warning in its log, and a scan of nothing.
set -euo pipefail

gitleaks=$(realpath "$1")
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
log="$work/log"
# gitleaks does not scan the file it is configured with, so use a copy outside the checkout.
config="$work/gitleaks.toml"
cp ci/gitleaks.toml "$config"
# text also shows files that git takes for binary, such as databases.
# remerge shows what a merge commit changed beyond git's automatic merge (git 2.36+).
log_opts="--full-history --text --diff-merges=remerge HEAD"

git --version
if [ "$(git rev-parse --is-shallow-repository)" != false ]; then
    echo "secret scan: the clone is shallow; fetch the whole history" >&2
    exit 1
fi
# The same options, given to git directly: it must accept them.
# shellcheck disable=SC2086
git log -p -U0 $log_opts >/dev/null

scan() { # description, pattern that proves something was scanned, gitleaks arguments
    local what=$1 proof=$2 status=0
    shift 2
    "$gitleaks" "$@" --config "$config" --gitleaks-ignore-path .gitleaksignore \
        --ignore-gitleaks-allow --redact --no-banner --no-color >"$log" 2>&1 || status=$?
    cat "$log"
    if [ "$status" -ne 0 ]; then
        echo "secret scan: $what failed or found a secret (exit $status)" >&2
        exit 1
    fi
    if grep -qE ' (WRN|ERR|FTL) ' "$log"; then
        echo "secret scan: $what logged a problem, so it may be incomplete" >&2
        exit 1
    fi
    if ! grep -qE "$proof" "$log"; then
        echo "secret scan: $what scanned nothing" >&2
        exit 1
    fi
}

scan "history scan" ' [1-9][0-9]* commits scanned' git --log-opts="$log_opts" .
scan "file scan" ' scanned ~[1-9][0-9]* bytes' dir .
echo "secret scan: no findings"
