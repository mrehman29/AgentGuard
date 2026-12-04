#!/usr/bin/env bash
# Deploy a release of the AgentGuard web service with Docker Compose, or roll back.
#
# usage:
#   scripts/deploy.sh vX.Y.Z                  deploy that release and wait until healthy
#   scripts/deploy.sh rollback                go back to the previously deployed release
#   scripts/deploy.sh --check-version vX.Y.Z  check the tag against VERSION and CHANGELOG.md
#
# Host settings come from the environment or deploy/.env (see deploy/.env.example).
# The release image is AGENTGUARD_REPOSITORY:vX.Y.Z. It is used if present, pulled if the
# repository is a registry path, or else built from this checkout when HEAD carries
# that tag and nothing is modified. Its version label must equal the tag.
#
# The current and previous images are recorded in AGENTGUARD_DEPLOY_STATE_DIR, outside
# the checkout. A rollback switches only the image: it never restores a database or
# reverses a migration (README.md, "Deployment"; docs/backup_and_restore.md).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd -P)
service=agentguard
data_uid=${AGENTGUARD_DATA_UID:-10001}
wait_timeout=${AGENTGUARD_WAIT_TIMEOUT:-120}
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
    local file="$root/deploy/.env" line key
    [ -f "$file" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        [[ $line =~ ^(AGENTGUARD_[A-Z_]+)=(.*)$ ]] || die "deploy/.env: not KEY=VALUE: $line"
        key=${BASH_REMATCH[1]}
        [ -n "${!key+set}" ] || export "$key=${BASH_REMATCH[2]}"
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
    if grep -qE '^[[:space:]]*(export[[:space:]]+)?[A-Z_]*API_KEY[[:space:]]*=[[:space:]]*[^[:space:]#]' \
        "$AGENTGUARD_ENV_FILE"; then
        die "AGENTGUARD_ENV_FILE sets an API key: put it in a key file and set <KEY>_FILE"
    fi
    state=${AGENTGUARD_DEPLOY_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/agentguard}
    [[ $state == /* ]] || die "AGENTGUARD_DEPLOY_STATE_DIR must be an absolute path: $state"
    AGENTGUARD_DEPLOY_STATE_DIR=$state outside_checkout AGENTGUARD_DEPLOY_STATE_DIR
    mkdir -p -m 0700 "$state"
    exec 9>"$state/lock"
    flock -n 9 || die "another deploy is running (lock $state/lock)"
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
        check_version "$tag"
        docker build --build-arg "AGENTGUARD_VERSION=$tag" -t "$image" "$root"
    fi
    local label
    label=$(docker image inspect --format \
        '{{index .Config.Labels "org.opencontainers.image.version"}}' "$image")
    [ "$label" = "$tag" ] || die "$image is labelled version '$label', not $tag"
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
    # The last release that became healthy, recorded before it is replaced. A container
    # that is running without a record (the first use of this script) counts as it.
    current=$(recorded current)
    if [ -z "$current" ]; then
        current=$(running_image)
        if [ -n "$current" ]; then record current "$current"; fi
    fi
    # On failure the records stay as they were, so a rollback returns to $current.
    if ! switch_to "$image"; then
        die "$image did not become healthy. To go back to ${current:-nothing}: scripts/deploy.sh rollback"
    fi
    if [ -n "$current" ] && [ "$current" != "$image" ]; then record previous "$current"; fi
    record current "$image"
}

rollback() {
    local previous current running target
    load_host_settings
    check_host
    previous=$(recorded previous)
    current=$(recorded current)
    running=$(running_image)
    # After a failed deploy, back to the last healthy release; otherwise to the one before.
    local recover=0
    if [ -n "$current" ] && [ "$running" != "$current" ]; then target=$current recover=1; else target=$previous; fi
    [ -n "$target" ] || die "no previous release is recorded in $state"
    [ "$target" != "$running" ] || die "$target is already deployed"
    docker image inspect "$target" >/dev/null 2>&1 || die "$target is no longer available"
    echo "deploy: rolling back to $target; the data directory is not changed"
    if ! switch_to "$target"; then
        die "$target did not become healthy. If ${running:-the newer release} migrated a database, see README.md, \"Deployment\""
    fi
    # A recovery keeps both records; a rollback swaps them, so a second one goes forward.
    if [ "$recover" = 0 ]; then
        if [ -n "$current" ]; then record previous "$current"; fi
        record current "$target"
    fi
}

case ${1:-} in
    rollback) [ $# -eq 1 ] || usage; rollback ;;
    --check-version) [ $# -eq 2 ] || usage; check_version "$2" ;;
    v*) [ $# -eq 1 ] || usage; deploy "$1" ;;
    *) usage ;;
esac
