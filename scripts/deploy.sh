#!/usr/bin/env bash
# Deploy a release of the AgentGuard web service with Docker Compose, or roll back.
#
# usage:
#   bash scripts/deploy.sh vX.Y.Z                  deploy that release and wait until healthy
#   bash scripts/deploy.sh rollback                go back to the previously deployed release
#   bash scripts/deploy.sh --check-version vX.Y.Z  check the tag against VERSION and CHANGELOG.md
#
# Host settings come from the environment or deploy/.env (see deploy/.env.example).
# The release image is AGENTGUARD_REPOSITORY:vX.Y.Z. It is used if present, pulled if the
# repository is a registry path, or else built from this checkout when HEAD carries
# that tag, nothing is modified and nothing it copies is untracked. Its version label
# must equal the tag.
#
# The current and previous images are recorded in AGENTGUARD_DEPLOY_STATE_DIR, outside
# the checkout. A rollback switches only the image: it never restores a database or
# reverses a migration (README.md, "Deployment"; docs/backup_and_restore.md).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd -P)
service=agentguard
data_uid=${AGENTGUARD_DATA_UID:-10001}
wait_timeout=${AGENTGUARD_WAIT_TIMEOUT:-120}
replayed_rollback="" # set by finish_settle when it completes an interrupted rollback
# What the application image copies (Dockerfile, .dockerignore).
build_inputs=(Dockerfile VERSION LICENSE requirements-runtime.lock app core sandbox)
semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'

die() {
    echo "deploy: $*" >&2
    exit 1
}

usage() {
    sed -n '4,7p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

valid_tag() {
    [[ $1 =~ $semver ]] || die "not a release tag (vMAJOR.MINOR.PATCH): $1"
}

check_version() { # tag: VERSION and the CHANGELOG.md heading agree with it
    local tag=$1 version
    valid_tag "$tag"
    version=$(tr -d '[:space:]' <"$root/VERSION")
    [ "v$version" = "$tag" ] || die "VERSION holds $version, not ${tag#v}"
    grep -qE "^## \[${version//./\\.}\]( |$)" "$root/CHANGELOG.md" ||
        die "CHANGELOG.md has no heading for $version"
    echo "deploy: $tag matches VERSION and CHANGELOG.md"
}

load_host_settings() { # deploy/.env: KEY=VALUE lines only, never run; the environment wins
    local file="$root/deploy/.env" line key value
    [ -f "$file" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%$'\r'} # a file saved with CRLF line ends
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        [[ $line =~ ^(AGENTGUARD_[A-Z_]+)=(.*)$ ]] || die "deploy/.env: not KEY=VALUE: $line"
        key=${BASH_REMATCH[1]} value=${BASH_REMATCH[2]}
        # One pair of quotes around the whole value is removed, as the shell would.
        if [[ $value =~ ^\"(.*)\"$ || $value =~ ^\'(.*)\'$ ]]; then value=${BASH_REMATCH[1]}; fi
        [ -n "${!key+set}" ] || export "$key=$value"
    done <"$file"
}

require_absolute() { # name kind
    local name=$1 value=${!1:-}
    [ -n "$value" ] || die "$name is not set (deploy/.env.example)"
    [[ $value == /* ]] || die "$name must be an absolute path: $value"
    case $2 in
        dir) [ -d "$value" ] || die "$name is not a directory: $value" ;;
        file) [ -f "$value" ] || die "$name is not a file: $value" ;;
    esac
}

outside_checkout() { # name: the path must not be inside this checkout
    local path
    path=$(realpath -m -- "${!1}")
    case $path/ in "$root"/*) die "$1 must be outside the checkout: $path" ;; esac
}

check_host() {
    docker compose version >/dev/null 2>&1 || die "the Docker Compose plugin is required"
    require_absolute AGENTGUARD_DATA_DIR dir
    require_absolute AGENTGUARD_ENV_FILE file
    require_absolute AGENTGUARD_SECRETS_DIR dir
    for name in AGENTGUARD_DATA_DIR AGENTGUARD_ENV_FILE AGENTGUARD_SECRETS_DIR; do
        outside_checkout "$name"
    done
    [ "$(stat -c %u "$AGENTGUARD_DATA_DIR")" = "$data_uid" ] ||
        die "AGENTGUARD_DATA_DIR must be owned by UID $data_uid, the service account"
    [ "$(( 8#$(stat -c %a "$AGENTGUARD_DATA_DIR") & 8#077 ))" -eq 0 ] ||
        die "AGENTGUARD_DATA_DIR must be accessible to its owner only (chmod 700)"
    # Keys go in files under AGENTGUARD_SECRETS_DIR (*_API_KEY_FILE), not in the settings,
    # which docker inspect shows to anyone who may use Docker.
    if grep -iqE '^[[:space:]]*(export[[:space:]]+)?[A-Z0-9_]*API_KEY[[:space:]]*=[[:space:]]*[^[:space:]#]' \
        "$AGENTGUARD_ENV_FILE"; then
        die "AGENTGUARD_ENV_FILE sets an API key: put it in a key file and set <KEY>_FILE"
    fi
    state=${AGENTGUARD_DEPLOY_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/agentguard}
    [[ $state == /* ]] || die "AGENTGUARD_DEPLOY_STATE_DIR must be an absolute path: $state"
    AGENTGUARD_DEPLOY_STATE_DIR=$state outside_checkout AGENTGUARD_DEPLOY_STATE_DIR
    mkdir -p -m 0700 "$state"
    exec 9>"$state/lock"
    flock -n 9 || die "another deploy is running (lock $state/lock)"
    finish_settle
}

compose() {
    docker compose --project-directory "$root" -f "$root/compose.yaml" "$@"
}

record() { # name image: replace the state file in one step
    printf '%s\n' "$2" >"$state/$1.tmp"
    mv -f "$state/$1.tmp" "$state/$1"
}

recorded() { # name: the image recorded, or nothing
    if [ -s "$state/$1" ]; then head -n 1 "$state/$1"; fi
}

settle() { # current previous: record a healthy switch; an empty previous is kept
    # Written in one step, then applied, so an interruption between the two records is
    # finished by the next run (finish_settle) instead of losing the fallback.
    printf '%s\n%s\n' "$1" "$2" >"$state/settle.tmp"
    mv -f "$state/settle.tmp" "$state/settle"
    finish_settle
}

finish_settle() { # apply a recorded switch; it also ends an unfinished rollback
    local current previous
    [ -s "$state/settle" ] || return 0
    { IFS= read -r current; IFS= read -r previous; } <"$state/settle"
    # A rollback's switch is complete once its settle is written: tell rollback() so a
    # retry stops here instead of rolling back again.
    if [ -s "$state/rollback" ]; then replayed_rollback=$current; fi
    if [ -n "$previous" ]; then record previous "$previous"; fi
    record current "$current"
    rm -f -- "$state/rollback" "$state/settle"
}

healthy_image() { # the image of the service container if it is running and healthy
    local id health
    id=$(AGENTGUARD_IMAGE=unset compose ps -q "$service" | head -n 1) || id=""
    [ -n "$id" ] || return 0
    health=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$id")
    if [ "$health" = healthy ]; then docker inspect --format '{{.Config.Image}}' "$id"; fi
}

running_image() { # the image of the service container, or nothing
    local id
    id=$(AGENTGUARD_IMAGE=unset compose ps -a -q "$service" | head -n 1) || id=""
    if [ -n "$id" ]; then docker inspect --format '{{.Config.Image}}' "$id"; fi
}

obtain() { # tag image: make the release image available locally
    local tag=$1 image=$2 repository=${2%:*}
    if docker image inspect "$image" >/dev/null 2>&1; then
        :
    elif [[ $repository == */* ]] && docker pull "$image"; then
        :
    else
        [ "$(git -C "$root" describe --tags --exact-match HEAD 2>/dev/null)" = "$tag" ] ||
            die "$image is not available, and HEAD is not tagged $tag to build it"
        [ -z "$(git -C "$root" status --porcelain --untracked-files=no)" ] ||
            die "the checkout has changes: build $tag from a clean checkout"
        # Untracked files in what the image copies would enter it but not the tag.
        [ -z "$(git -C "$root" status --porcelain --untracked-files=all -- "${build_inputs[@]}")" ] ||
            die "the checkout has untracked files in ${build_inputs[*]}: build $tag from a clean checkout"
        check_version "$tag"
        docker build --build-arg "AGENTGUARD_VERSION=$tag" -t "$image" "$root"
    fi
    check_label "$image"
}

check_label() { # image: its version label must equal its tag
    local label
    label=$(docker image inspect --format \
        '{{index .Config.Labels "org.opencontainers.image.version"}}' "$1")
    [ "$label" = "${1##*:}" ] || die "$1 is labelled version '$label', not ${1##*:}"
}

switch_to() { # image: start the service on it and wait until it is healthy
    local image=$1 port=${AGENTGUARD_PORT:-8000}
    echo "deploy: starting $image"
    if ! AGENTGUARD_IMAGE=$image compose up -d --no-build --pull never --wait \
        --wait-timeout "$wait_timeout" "$service"; then
        AGENTGUARD_IMAGE=$image compose ps -a "$service" >&2
        AGENTGUARD_IMAGE=$image compose logs --tail 50 "$service" >&2
        return 1
    fi
    AGENTGUARD_IMAGE=$image compose ps "$service"
    if command -v curl >/dev/null; then
        curl --fail --silent --show-error --max-time 5 "http://127.0.0.1:$port/health" >/dev/null ||
            return 1
    fi
    echo "deploy: $image is healthy on 127.0.0.1:$port"
}

deploy() { # tag
    local tag=$1 image current
    valid_tag "$tag"
    load_host_settings
    check_host
    image="${AGENTGUARD_REPOSITORY:-agentguard}:$tag"
    obtain "$tag" "$image"
    # A deploy replaces a rollback that did not finish.
    rm -f -- "$state/rollback"
    # The last release that became healthy, recorded before it is replaced. A healthy
    # container without a record (the first use of this script) counts as it.
    current=$(recorded current)
    if [ -z "$current" ]; then
        current=$(healthy_image)
        if [ -n "$current" ]; then record current "$current"; fi
    fi
    # On failure the records stay as they were, so a rollback returns to $current.
    if ! switch_to "$image"; then
        [ -n "$current" ] || die "$image did not become healthy, and no earlier release is recorded to roll back to"
        die "$image did not become healthy. To go back to $current: bash scripts/deploy.sh rollback"
    fi
    local previous=""
    if [ -n "$current" ] && [ "$current" != "$image" ]; then previous=$current; fi
    settle "$image" "$previous"
}

rollback() {
    local previous current running target
    load_host_settings
    check_host
    if [ -n "$replayed_rollback" ]; then
        echo "deploy: the interrupted rollback to $replayed_rollback is now complete"
        return 0
    fi
    previous=$(recorded previous)
    current=$(recorded current)
    running=$(running_image)
    # A rollback that did not finish is finished first. After a failed deploy, back to
    # the last healthy release; otherwise to the one before.
    local mode pending
    pending=$(recorded rollback)
    if [ -n "$pending" ]; then
        target=$pending mode=finish
    elif [ -n "$current" ] && [ "$running" != "$current" ]; then
        target=$current mode=recover
    else
        target=$previous mode=rollback
    fi
    [ -n "$target" ] || die "no previous release is recorded in $state"
    [ "$mode" != rollback ] || [ "$target" != "$running" ] || die "$target is already deployed"
    docker image inspect "$target" >/dev/null 2>&1 || die "$target is no longer available"
    check_label "$target"
    # Recorded before every switch: a retry after a failure or an interruption goes on
    # to $target, instead of reading the running image as a new starting point.
    record rollback "$target"
    echo "deploy: rolling back to $target; the data directory is not changed"
    if ! switch_to "$target"; then
        die "$target did not become healthy. If the newer release migrated a database, see docs/backup_and_restore.md, \"Rolling back a release\", then run the rollback again"
    fi
    # A rollback swaps the records, so a second one goes forward. A recovery (the target
    # is already current) keeps previous; both clear the pending target.
    local previous_now=""
    if [ -n "$current" ] && [ "$current" != "$target" ]; then previous_now=$current; fi
    settle "$target" "$previous_now"
}

case ${1:-} in
    rollback) [ $# -eq 1 ] || usage; rollback ;;
    --check-version) [ $# -eq 2 ] || usage; check_version "$2" ;;
    v*) [ $# -eq 1 ] || usage; deploy "$1" ;;
    *) usage ;;
esac
