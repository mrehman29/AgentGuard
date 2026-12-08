#!/usr/bin/env bash
# Deploy a release of the AgentGuard web service with Docker Compose, or roll back.
#
# usage:
#   bash scripts/deploy.sh vX.Y.Z                    deploy that release and wait until healthy
#   bash scripts/deploy.sh rollback [--restore COPY] go back to the previously deployed release
#   bash scripts/deploy.sh restore COPY              restore the ledger and restart the same release
#   bash scripts/deploy.sh status [--env]            show the records and what a rollback would start
#   bash scripts/deploy.sh hold [COMMAND...]         run a shell, or COMMAND, holding the project's lock
#   bash scripts/deploy.sh --check-version vX.Y.Z    check the tag against VERSION and CHANGELOG.md
#
# Host settings come from the environment or deploy/.env (see deploy/.env.example).
# The release image is AGENTGUARD_REPOSITORY:vX.Y.Z. It is used if present, pulled if the
# repository is a registry path, or else built from this checkout when HEAD carries
# that tag, nothing is modified and nothing it copies is untracked. Its version label
# must equal the tag.
#
# Every deploy, rollback and restore of a Compose project holds one lock, in a fixed
# directory of this host, /var/lib/agentguard-deploy/<project>/lock, beside the records.
# No setting moves it, so runs from other checkouts, shells or settings serialize. That
# directory, the project's and the lock must belong to the account that runs the script,
# with no group or other access, and none may be a symlink. A data directory is claimed,
# by its device and inode, by the first project that uses it; another project is refused
# it, through any path, symlink or bind mount on the same filesystem. A rollback switches
# only the image; with --restore COPY it first stops the service and restores the ledger
# from COPY, a file in the data directory, with the image it rolls back to, all under the
# lock. restore COPY does the same with the current release and starts it again. hold
# runs manual maintenance (a key database restore) under the lock, which the shell or
# command inherits (README.md, "Deployment"; docs/backup_and_restore.md, "Restoring with
# Compose", "Rolling back a release").
#
# Records, each replaced in one step (mv). A release is recorded as its tag and the ID
# of the image the tag named when it was deployed; a rollback refuses a tag that now
# names another image.
#   current, previous  the last healthy release and the one before it; current also holds,
#                      on a third line, the last change that completed: what it was (a
#                      deploy, a rollback, with its --restore copy, or a restore) and when
#   rollback           the target of a rollback or recovery that has not finished; on a
#                      third line the copy to restore before the switch (--restore), and
#                      once it is restored, on a fourth line that copy instead: one record,
#                      so the target is never pending without its copy, and a restored
#                      copy is never applied again over what the started release wrote.
#                      Once completed, the same restore, or rollback --restore after a
#                      rollback with a restore, is refused (current's last change) unless
#                      AGENTGUARD_RESTORE_AGAIN=1
#   restoring          a restore that has not finished: the copy, its phase (replacing:
#                      the service is stopped and the ledger may not be replaced yet;
#                      restored: the ledger is replaced, the release not started yet or
#                      not recorded) and the release. A retry in phase restored only starts
#                      the release and records it; it never applies the copy again.
#   settle             a journal of a healthy switch: current, previous (empty: kept), the
#                      operation (deploy or rollback), their image IDs, and the change
# Pending work, which the next run finishes before anything else (under the lock):
#   none                nothing to finish
#   rollback            the switch may not have happened: a rollback switches to the target
#   rollback with copy  the restore may not have happened: a rollback (plain or with the
#                       same --restore) stops the service, restores again (an earlier
#                       pre-restore copy is kept under a new name), records the copy as
#                       restored and then switches
#   rollback, restored  the copy is restored: a rollback (plain or with the same --restore)
#                       only switches; another copy is refused while the target runs healthy
#   restoring           finished by restore with the same copy (see above)
#   rollback + settle   the switch was healthy: the journal is applied
#   settle              the same; rollback is removed first and settle last, so the journal
#                       still names its operation when the rollback record is gone
# After a rollback's journal is applied, that run of rollback stops: the switch it was
# asked for is done. After a deploy's, a rollback goes on from the deployed release. A
# deploy removes a pending rollback, with its copy: it replaces it.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd -P)
service=agentguard
data_uid=${AGENTGUARD_DATA_UID:-10001}
wait_timeout=${AGENTGUARD_WAIT_TIMEOUT:-120}
# Not a setting, on purpose: every run of a project must find the same lock.
deploy_root=/var/lib/agentguard-deploy
replayed_rollback="" # set by finish_settle when it completes an interrupted rollback
state="" project=""
# What the application image copies (Dockerfile, .dockerignore).
build_inputs=(Dockerfile VERSION LICENSE requirements-runtime.lock app core sandbox)
semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'

die() {
    echo "deploy: $*" >&2
    exit 1
}

usage() {
    sed -n '4,10p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

valid_tag() {
    [[ $1 =~ $semver ]] || die "not a release tag (vMAJOR.MINOR.PATCH): $1"
}

valid_copy() { # a file name in the data directory, not the ledger itself
    [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] && [ "$1" != guard_state.db ] ||
        die "restore takes the name of a copy in the data directory, such as guard_state.db.v2.bak: $1"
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
        # The restore override is read only from the command's environment, never from
        # this file: a value there would turn the refusal off for good.
        [[ $key == AGENTGUARD_RESTORE_AGAIN ]] && continue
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
    command -v flock >/dev/null 2>&1 || die "flock is required (util-linux): it holds the project's lock"
    require_absolute AGENTGUARD_DATA_DIR dir
    require_absolute AGENTGUARD_ENV_FILE file
    require_absolute AGENTGUARD_SECRETS_DIR dir
    for name in AGENTGUARD_DATA_DIR AGENTGUARD_ENV_FILE AGENTGUARD_SECRETS_DIR; do
        outside_checkout "$name"
    done
    # The directory itself, as Docker mounts it, through any symlink. The group is not
    # checked: with mode 0700 it grants nothing.
    [ "$(stat -L -c %u -- "$AGENTGUARD_DATA_DIR")" = "$data_uid" ] ||
        die "AGENTGUARD_DATA_DIR must be owned by UID $data_uid, the service account"
    [ "$(( 8#$(stat -L -c %a -- "$AGENTGUARD_DATA_DIR") & 8#077 ))" -eq 0 ] ||
        die "AGENTGUARD_DATA_DIR must be accessible to its owner only (chmod 700)"
    # Keys go in files under AGENTGUARD_SECRETS_DIR (*_API_KEY_FILE), not in the settings,
    # which docker inspect shows to anyone who may use Docker.
    if grep -iqE '^[[:space:]]*(export[[:space:]]+)?[A-Z0-9_]*API_KEY[[:space:]]*=[[:space:]]*[^[:space:]#]' \
        "$AGENTGUARD_ENV_FILE"; then
        die "AGENTGUARD_ENV_FILE sets an API key: put it in a key file and set <KEY>_FILE"
    fi
    state_dir
    local setup="sudo install -d -o \"\$(id -u)\" -g \"\$(id -g)\" -m 0700 $deploy_root"
    [ -e "$deploy_root" ] || [ -L "$deploy_root" ] ||
        die "$deploy_root does not exist. Create it once, for the account that deploys: $setup"
    private_dir "$deploy_root" "It is created once, for the account that deploys: $setup"
    claim_data_dir
    [ -e "$state" ] || [ -L "$state" ] || mkdir -m 0700 "$state"
    private_dir "$state" "The script creates it in $deploy_root, mode 0700"
    private_lock
    flock -n 9 || die "another deploy, rollback or restore of Compose project $project is running (lock $state/lock; fuser -v $state/lock lists the processes that hold it)"
    finish_settle
}

private_dir() { # path hint: a directory of this account alone, as the lock relies on
    local path=$1 owner mode
    [ ! -L "$path" ] || die "$path is a symlink: it must be a real directory. $2"
    [ -d "$path" ] || die "$path is not a directory: it must be a real directory. $2"
    owner=$(stat -c %u -- "$path") mode=$(stat -c %a -- "$path")
    [ "$owner" = "$(id -u)" ] ||
        die "$path belongs to UID $owner, not to this account (UID $(id -u)): deploy as the account that owns it. $2"
    [ "$(( 8#$mode & 8#077 ))" -eq 0 ] ||
        die "$path has mode $mode: it must give group and others no access (chmod 700 $path). $2"
}

private_lock() { # open the project's lock as file descriptor 9
    local lock=$state/lock
    if [ -e "$lock" ] || [ -L "$lock" ]; then
        [ ! -L "$lock" ] && [ -f "$lock" ] && [ "$(stat -c %u -- "$lock")" = "$(id -u)" ] ||
            die "$lock must be a regular file of this account (UID $(id -u)), not a symlink: when no deploy is running (fuser -v $lock), remove it and run again"
    fi
    local mask
    mask=$(umask)
    umask 077
    exec 9>>"$lock"
    umask "$mask"
}

compose() {
    docker compose --project-directory "$root" -f "$root/compose.yaml" "$@"
}

state_dir() { # the records and lock of this Compose project
    [ -z "${AGENTGUARD_DEPLOY_STATE_DIR+set}" ] ||
        die "AGENTGUARD_DEPLOY_STATE_DIR is no longer used: the records and the lock are in $deploy_root/<project>. Move the files of that directory there (README.md, \"Deployment\"), then unset it and remove it from deploy/.env"
    # The project as Compose resolves it: COMPOSE_PROJECT_NAME, a .env file of the
    # checkout, or the name in compose.yaml.
    project=$(compose config --no-interpolate 2>/dev/null | sed -n 's/^name: //p' | head -n 1) || project=""
    [[ $project =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "cannot read the Compose project name (docker compose config): '$project'"
    state=$deploy_root/$project
}

claim_data_dir() { # a data directory belongs to one Compose project
    local data claim owner
    data=$(realpath -- "$AGENTGUARD_DATA_DIR")
    [ -e "$deploy_root/data" ] || [ -L "$deploy_root/data" ] || mkdir -m 0700 "$deploy_root/data"
    private_dir "$deploy_root/data" "The script creates it in $deploy_root, mode 0700"
    # Keyed by the directory's device and inode, the same through a symlink or a bind
    # mount of it; the path is only for the messages.
    claim=$deploy_root/data/$(stat -L -c 'dev%d-ino%i' -- "$data")
    ln -s -- "$project" "$claim" 2>/dev/null || : # atomic: the first project keeps it
    owner=$(readlink -- "$claim") || die "cannot read the claim $claim on $data"
    [ "$owner" = "$project" ] ||
        die "AGENTGUARD_DATA_DIR $data belongs to Compose project $owner: two projects must never share a data directory (only after $owner is removed for good, remove its claim $claim)"
}

record() { # name line...: replace the record, one value a line, in one step
    local name=$1
    shift
    printf '%s\n' "$@" >"$state/$name.tmp"
    mv -f "$state/$name.tmp" "$state/$name"
}

recorded_restored() { # the copy a pending rollback has already restored, or nothing
    if [ -s "$state/rollback" ]; then sed -n 4p "$state/rollback"; fi
}

restoring() { # sets restoring_copy, _phase, _release, _release_id from a pending restore
    restoring_copy="" restoring_phase="" restoring_release="" restoring_release_id=""
    [ -s "$state/restoring" ] || return 0
    {
        IFS= read -r restoring_copy
        IFS= read -r restoring_phase
        IFS= read -r restoring_release || :
        IFS= read -r restoring_release_id || :
    } <"$state/restoring"
}

recorded() { # name: the image (or copy) recorded, or nothing
    if [ -s "$state/$1" ]; then sed -n 1p "$state/$1"; fi
}

recorded_id() { # name: the image ID recorded with it, or nothing
    if [ -s "$state/$1" ]; then sed -n 2p "$state/$1"; fi
}

recorded_change() { # the last change that completed, as the current record holds it
    if [ -s "$state/current" ]; then sed -n 3p "$state/current"; fi
}

completed() { # what: the change as recorded, with the time it completed
    printf '%s, completed %s' "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}

recorded_copy() { # the copy a pending rollback restores before its switch, or nothing
    if [ -s "$state/rollback" ]; then sed -n 3p "$state/rollback"; fi
}

settle() { # current current_id previous previous_id operation change: record a healthy switch
    # Written in one step, then applied, so an interruption between the records is
    # finished by the next run (finish_settle) instead of losing the fallback. An empty
    # previous is kept.
    printf '%s\n%s\n%s\n%s\n%s\n%s\n' "$1" "$3" "$5" "$2" "$4" "$(completed "$6")" >"$state/settle.tmp"
    mv -f "$state/settle.tmp" "$state/settle"
    finish_settle
}

read_settle() { # sets settled_current, _previous, _operation, _current_id, _previous_id, _change
    settled_current="" settled_previous="" settled_operation="" settled_current_id="" settled_previous_id=""
    settled_change=""
    [ -s "$state/settle" ] || return 0
    {
        IFS= read -r settled_current
        IFS= read -r settled_previous
        IFS= read -r settled_operation || :
        IFS= read -r settled_current_id || :
        IFS= read -r settled_previous_id || :
        IFS= read -r settled_change || :
    } <"$state/settle"
    # A journal without the operation (an earlier build of this script) was a rollback's
    # if its target is still recorded.
    if [ -z "$settled_operation" ]; then
        if [ -s "$state/rollback" ]; then settled_operation=rollback; else settled_operation=deploy; fi
    fi
}

finish_settle() { # apply a recorded switch; it also ends an unfinished rollback
    [ -s "$state/settle" ] || return 0
    read_settle
    # A rollback's switch is complete once its journal is written: tell rollback() so a
    # retry stops here instead of rolling back again.
    if [ "$settled_operation" = rollback ]; then replayed_rollback=$settled_current; fi
    if [ -n "$settled_previous" ]; then record previous "$settled_previous" "$settled_previous_id"; fi
    record current "$settled_current" "$settled_current_id" "$settled_change"
    rm -f -- "$state/rollback"
    rm -f -- "$state/settle" # last: until it is gone, it names the operation
}

rollback_target() { # sets target, target_id and mode from the records and running
    # A rollback that did not finish is finished first. After a failed deploy, back to
    # the last healthy release; otherwise to the one before.
    if [ -n "$pending" ]; then
        target=$pending target_id=$pending_id mode=finish
    elif [ -n "$current" ] && [ "$running" != "$current" ]; then
        target=$current target_id=$current_id mode=recover
    else
        target=$previous target_id=$previous_id mode=rollback
    fi
}

service_container() { # [-a]: the service's own container, never a one-off of compose run
    # (a compose run killed before its --rm cleanup leaves one, which compose ps lists)
    docker ps "$@" -q --filter "label=com.docker.compose.project=$project" \
        --filter "label=com.docker.compose.service=$service" \
        --filter label=com.docker.compose.oneoff=False | head -n 1
}

healthy_image() { # the image of the service container if it is running and healthy
    local id health
    id=$(service_container) || id=""
    [ -n "$id" ] || return 0
    health=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$id")
    if [ "$health" = healthy ]; then docker inspect --format '{{.Config.Image}}' "$id"; fi
}

running_image() { # the image of the service container, or nothing
    local id
    id=$(service_container -a) || id=""
    if [ -n "$id" ]; then docker inspect --format '{{.Config.Image}}' "$id"; fi
}

running_image_id() { # the ID of the image the service container was created from, or nothing
    local id
    id=$(service_container -a) || id=""
    if [ -n "$id" ]; then docker inspect --format '{{.Image}}' "$id"; fi
}

image_id() { # image: the ID its tag names now
    docker image inspect --format '{{.Id}}' "$1"
}

verify_image() { # image id [command]: the tag must still name the image recorded with it
    local actual
    docker image inspect "$1" >/dev/null 2>&1 || die "$1 is no longer available"
    [ -n "$2" ] || die "$1 was recorded without an image ID (by an earlier build of this script), so it cannot be checked. If it is still that release, deploy it by its tag: bash scripts/deploy.sh ${1##*:}"
    actual=$(image_id "$1")
    [ "$actual" = "$2" ] || die "$1 now names image $actual, not $2, which was deployed under that tag. If $2 still exists, tag it back (docker tag $2 $1) and run ${3:-the rollback} again"
    check_label "$1"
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

stop_unverified() { # image id: stop the service if its container runs another image
    local image=$1 id=$2 configured started
    configured=$(running_image)
    started=$(running_image_id)
    # Only a container started from this tag: when compose up failed before it
    # recreated the container (a config error, a port clash), the one still
    # running is the previous release. It is left running when it carries another
    # tag. When the same tag was redeployed after a retag, that container carries
    # the same tag but the older image ID: it is stopped, fail closed, and the
    # change is said on stderr.
    if [ "$configured" = "$image" ] && [ -n "$started" ] && [ "$started" != "$id" ]; then
        AGENTGUARD_IMAGE=$image compose stop "$service"
        echo "deploy: the tag $image was changed meanwhile and the service is stopped: the container runs image $started, not the verified $id" >&2
    fi
}

switch_to() { # image id: start the service on it and wait until it is healthy
    # Started by its tag, so that the container shows the release (compose ps, status).
    # The tag is re-checked just before the start, so a tag changed meanwhile (docker
    # build, tag or pull) is refused before anything starts; one changed in the instant
    # between that check and the start is caught by the check after the healthy start,
    # which stops the service. Nothing is recorded as deployed in either case.
    local image=$1 id=$2 port=${AGENTGUARD_PORT:-8000} started now
    echo "deploy: starting $image"
    now=$(image_id "$image" 2>/dev/null) || now=""
    [ "$now" = "$id" ] ||
        die "$image now names image ${now:-none}, not $id, which was verified for this run: its tag was changed meanwhile (docker build, tag or pull). Nothing was started, and nothing is recorded as deployed. Tag it back (docker tag $id $image) and run the same command again"
    if ! AGENTGUARD_IMAGE=$image compose up -d --no-build --pull never --wait \
        --wait-timeout "$wait_timeout" "$service"; then
        AGENTGUARD_IMAGE=$image compose ps -a "$service" >&2
        AGENTGUARD_IMAGE=$image compose logs --tail 50 "$service" >&2
        stop_unverified "$image" "$id"
        return 1
    fi
    AGENTGUARD_IMAGE=$image compose ps "$service"
    if command -v curl >/dev/null; then
        curl --fail --silent --show-error --max-time 5 "http://127.0.0.1:$port/health" >/dev/null || {
            stop_unverified "$image" "$id"
            return 1
        }
    fi
    started=$(running_image_id)
    if [ "$started" != "$id" ]; then
        # Fail closed: the image that started was never verified, so it is stopped
        # before anything is recorded, though it ran from its start until this check.
        AGENTGUARD_IMAGE=$image compose stop "$service"
        die "$image started image ${started:-none}, not $id, which was verified for this run: its tag was changed meanwhile (docker build, tag or pull). The service is stopped, and nothing is recorded as deployed. Tag it back (docker tag $id $image) and run the same command again"
    fi
    echo "deploy: $image is healthy on 127.0.0.1:$port"
}

deploy() { # tag
    local tag=$1 image new_id current current_id previous="" previous_id=""
    valid_tag "$tag"
    load_host_settings
    check_host
    image="${AGENTGUARD_REPOSITORY:-agentguard}:$tag"
    obtain "$tag" "$image"
    new_id=$(image_id "$image")
    # A deploy replaces a rollback that did not finish, with its copy, and a restore
    # whose ledger is replaced. One still replacing it must be finished first.
    restoring
    [ "$restoring_phase" != replacing ] ||
        die "a restore from $restoring_copy is replacing the ledger and did not finish; the service is stopped. Finish it first: bash scripts/deploy.sh restore $restoring_copy"
    rm -f -- "$state/rollback"
    rm -f -- "$state/restoring"
    # The last release that became healthy, recorded before it is replaced. A healthy
    # container without a record (the first use of this script) counts as it.
    current=$(recorded current)
    current_id=$(recorded_id current)
    if [ -z "$current" ]; then
        current=$(healthy_image)
        if [ -n "$current" ]; then
            current_id=$(running_image_id)
            record current "$current" "$current_id"
        fi
    elif [ -z "$current_id" ] && [ "$(running_image)" = "$current" ]; then
        current_id=$(running_image_id) # a record of an earlier build: the image that runs
    fi
    # On failure the records stay as they were, so a rollback returns to $current.
    if ! switch_to "$image" "$new_id"; then
        [ -n "$current" ] || die "$image did not become healthy, and no earlier release is recorded to roll back to"
        die "$image did not become healthy. To go back to $current: bash scripts/deploy.sh rollback"
    fi
    if [ -n "$current" ] && [ "$current" != "$image" ]; then previous=$current previous_id=$current_id; fi
    settle "$image" "$new_id" "$previous" "$previous_id" deploy "deploy of $image"
}

restore_ledger() { # image id copy [stopped]: stop the service and restore the ledger
    local image=$1 id=$2 copy=$3 stopped=${4:-}
    echo "deploy: stopping the service to restore the ledger from $copy with $image"
    AGENTGUARD_IMAGE=$image compose stop "$service"
    # Called once the service is stopped and before the ledger is touched (restore
    # records its phase there, so that "the service is stopped" is true), with the
    # values as arguments, so it does not rely on the caller's variables.
    if [ -n "$stopped" ]; then "$stopped" "$copy" "$image" "$id"; fi
    # In a one-off container of the verified image, by its ID, never by its tag, which
    # could name another image by now; as the service account. An earlier pre-restore
    # copy, with any -wal or -shm file of it, is kept under a new name, so that a retry
    # restores again instead of being refused; restore then copies the ledger it
    # replaces to that name.
    # shellcheck disable=SC2016 # expanded in the container
    # It stays in the image's working directory, where python -m finds core.storage.
    if ! AGENTGUARD_IMAGE=$id compose run --rm --no-deps -T "$service" sh -c '
        db=/var/lib/agentguard/guard_state.db
        stamp=$(date -u +%Y%m%dT%H%M%S%NZ)
        for f in "$db.pre-restore.bak" "$db.pre-restore.bak-wal" "$db.pre-restore.bak-shm"; do
            if [ -e "$f" ]; then
                mv -n "$f" "$db.pre-restore.bak.$stamp${f#"$db.pre-restore.bak"}"
                [ ! -e "$f" ] || exit 1
            fi
        done
        exec python -m core.storage restore "/var/lib/agentguard/$1" "$db" --force
    ' sh "$copy"; then
        die "the restore from $copy failed, and the service is stopped. Run the command again with the right copy (docs/backup_and_restore.md), or deploy a release"
    fi
}

rollback() { # [copy]
    local copy=${1:-} previous previous_id current current_id pending pending_id running
    local target target_id mode restored_from=""
    local restoring_copy restoring_phase restoring_release restoring_release_id
    load_host_settings
    check_host
    restoring
    [ -z "$restoring_copy" ] ||
        die "a restore from $restoring_copy did not finish ($restoring_phase): finish it first (bash scripts/deploy.sh restore $restoring_copy; bash scripts/deploy.sh status shows it)"
    if [ -n "$replayed_rollback" ]; then
        echo "deploy: the interrupted rollback to $replayed_rollback is now complete"
        return 0
    fi
    previous=$(recorded previous) previous_id=$(recorded_id previous)
    current=$(recorded current) current_id=$(recorded_id current)
    pending=$(recorded rollback) pending_id=$(recorded_id rollback)
    running=$(running_image)
    if [ -z "$current_id" ] && [ -n "$current" ] && [ "$running" = "$current" ]; then
        current_id=$(running_image_id) # a record of an earlier build: the image that runs
    fi
    # A restore that did not finish is finished, unless another copy is named.
    if [ -z "$copy" ] && [ -n "$pending" ]; then copy=$(recorded_copy); fi
    # A copy already restored for this rollback is never applied again: the release may
    # have started on it and written to the ledger. Another copy only while it does not
    # run healthy.
    if [ -n "$pending" ]; then restored_from=$(recorded_restored); fi
    if [ -n "$restored_from" ] && [ -n "$copy" ]; then
        if [ "$copy" = "$restored_from" ]; then
            copy=""
        elif [ "$(healthy_image)" = "$pending" ]; then
            die "the ledger was already restored from $restored_from for the rollback to $pending, which runs healthy and may have written to it since: finish the rollback with bash scripts/deploy.sh rollback (it only records the switch), then restore another copy with bash scripts/deploy.sh restore"
        fi
    fi
    # After a completed rollback with a restore, the same command (for example after a
    # dropped session) would go forward to the newer release and restore under it:
    # refused unless asked for deliberately.
    local change
    change=$(recorded_change)
    if [ -z "$pending" ] && [ -n "$copy" ] && [[ $change == *", with the ledger restored from "*", completed "* ]] &&
        [ "${AGENTGUARD_RESTORE_AGAIN:-}" != 1 ]; then
        die "the last change was a completed rollback with a restore ($change). Running rollback --restore again would switch to $previous and restore $copy under it, losing what was written since. To do that deliberately: AGENTGUARD_RESTORE_AGAIN=1 bash scripts/deploy.sh rollback --restore $copy"
    fi
    rollback_target
    [ -n "$target" ] || die "no previous release is recorded in $state"
    [ "$mode" != rollback ] || [ "$target" != "$running" ] || die "$target is already deployed"
    verify_image "$target" "$target_id"
    # Recorded before every switch: a retry after a failure or an interruption goes on
    # to $target, instead of reading the running image as a new starting point. The copy
    # is in the same record, written in one step, so a retry (plain or with the same
    # --restore) always restores it first. Once restored, and before the release starts,
    # it is recorded as restored, so no retry applies it again.
    if [ -n "$copy" ]; then
        record rollback "$target" "$target_id" "$copy" ""
        restore_ledger "$target" "$target_id" "$copy"
        restored_from=$copy
        record rollback "$target" "$target_id" "" "$restored_from"
    else
        record rollback "$target" "$target_id" "" "$restored_from"
    fi
    echo "deploy: rolling back to $target"
    if ! switch_to "$target" "$target_id"; then
        die "$target did not become healthy. If the newer release migrated a database, see docs/backup_and_restore.md, \"Rolling back a release\", then run the rollback again"
    fi
    # A rollback swaps the records, so a second one goes forward. A recovery (the target
    # is already current) keeps previous; both clear the pending target.
    local previous_now="" previous_now_id=""
    if [ -n "$current" ] && [ "$current" != "$target" ]; then previous_now=$current previous_now_id=$current_id; fi
    local change="rollback to $target"
    if [ "$current" = "$target" ]; then change="return to $target after a failed deploy"; fi
    if [ -n "$restored_from" ]; then change="$change, with the ledger restored from $restored_from"; fi
    settle "$target" "$target_id" "$previous_now" "$previous_now_id" rollback "$change"
}

mark_replacing() { # copy release release_id: restore's phase once the service is stopped
    record restoring "$1" replacing "$2" "$3"
}

restore() { # copy: restore the ledger with the current release, then start it again
    local copy=$1 current current_id running
    local restoring_copy restoring_phase restoring_release restoring_release_id
    load_host_settings
    check_host
    current=$(recorded current) current_id=$(recorded_id current)
    running=$(running_image)
    [ -n "$current" ] || die "no release is recorded in $state"
    [ -z "$(recorded rollback)" ] ||
        die "a rollback to $(recorded rollback) did not finish: finish it first (bash scripts/deploy.sh rollback; bash scripts/deploy.sh status shows it), or use rollback --restore"
    [ -n "$running" ] ||
        die "no container of the service exists, so nothing shows that $current is deployed: deploy it (bash scripts/deploy.sh ${current##*:}), then restore"
    [ "$running" = "$current" ] ||
        die "the service container runs $running, not the recorded $current (a deploy that did not finish, or a container started by hand): deploy a release or roll back first (bash scripts/deploy.sh status)"
    if [ -z "$current_id" ]; then current_id=$(running_image_id); fi
    verify_image "$current" "$current_id" "bash scripts/deploy.sh restore $copy"
    restoring
    # A completed restore of this copy, run again (for example after a dropped session),
    # would replace everything written since: refused unless asked for deliberately.
    local change
    change=$(recorded_change)
    if [ -z "$restoring_phase" ] && [[ $change == "restore of $copy into $current, completed "* ]] &&
        [ "${AGENTGUARD_RESTORE_AGAIN:-}" != 1 ]; then
        die "$copy was already restored into $current (${change##*, }), and the service may have written to the ledger since. To restore it again deliberately, losing that: AGENTGUARD_RESTORE_AGAIN=1 bash scripts/deploy.sh restore $copy"
    fi
    if [ "$restoring_phase" = restored ] && [ "$copy" != "$restoring_copy" ]; then
        die "the ledger was already replaced from $restoring_copy by a restore that did not finish, and $current may have started on it: finish it with bash scripts/deploy.sh restore $restoring_copy (it only starts the release), then restore another copy"
    fi
    # The phase is recorded in one step at each part, so a retry knows whether the copy
    # is applied. replacing is recorded once the service is stopped, before the ledger is
    # touched: a kill before it leaves nothing recorded and the ledger as it was, so the
    # retry simply starts over. While replacing, a retry restores again, which loses
    # nothing; once restored, the release may have started and written, so a retry only
    # starts it and never applies the copy again.
    if [ "$restoring_phase" != restored ]; then
        restore_ledger "$current" "$current_id" "$copy" mark_replacing
        record restoring "$copy" restored "$current" "$current_id"
    else
        echo "deploy: the ledger is already restored from $copy; starting $current"
    fi
    switch_to "$current" "$current_id" ||
        die "$current did not become healthy after the restore from $copy. Check its logs (docker compose logs agentguard), then run the same restore again (it only starts the release), or deploy a release"
    # Recorded once it is healthy, so status tells a finished restore from one that
    # stopped part way, then the pending restore is removed; a retry between the two
    # only starts the release and records it again.
    record current "$current" "$current_id" "$(completed "restore of $copy into $current")"
    rm -f -- "$state/restoring"
}

hold() { # [command...]: run it, or a shell, with the project's lock held
    load_host_settings
    check_host
    echo "deploy: holding the lock of Compose project $project ($state/lock) until this and every process started in it have exited (background jobs too); deploy, rollback and restore are refused meanwhile" >&2
    if [ $# -eq 0 ]; then set -- "${SHELL:-bash}"; fi
    exec "$@" # file descriptor 9, which holds the lock, stays open in it
}

show_release() { # image id
    if [ -n "$1" ]; then echo "$1 (${2:-no image ID recorded})"; else echo none; fi
}

status() { # [--env]: read-only; a journal not yet applied is shown as applied
    local previous previous_id current current_id pending pending_id running target target_id mode copy
    local settled_current settled_previous settled_operation settled_current_id settled_previous_id
    local settled_change change restored_from
    local restoring_copy restoring_phase restoring_release restoring_release_id
    load_host_settings
    state_dir
    previous=$(recorded previous) previous_id=$(recorded_id previous)
    current=$(recorded current) current_id=$(recorded_id current)
    pending=$(recorded rollback) pending_id=$(recorded_id rollback)
    copy=$(recorded_copy) restored_from=$(recorded_restored)
    change=$(recorded_change)
    restoring
    running=$(running_image)
    read_settle
    if [ -n "$settled_current" ]; then
        current=$settled_current current_id=$settled_current_id pending="" pending_id="" copy="" restored_from=""
        change=$settled_change
        if [ -n "$settled_previous" ]; then previous=$settled_previous previous_id=$settled_previous_id; fi
    fi
    if [ -z "$current_id" ] && [ -n "$current" ] && [ "$running" = "$current" ]; then
        current_id=$(running_image_id)
    fi
    if [ "$settled_operation" = rollback ]; then
        target="" target_id="" mode=done
    else
        rollback_target
        if [ "$mode" = rollback ] && [ "$target" = "$running" ]; then target="" target_id=""; fi
    fi
    if [ "${1:-}" = --env ]; then
        # The host settings as this script uses them (the environment wins over
        # deploy/.env), the deployed release, and the image a rollback would start.
        # The restore override is not a host setting: it is read only from the command's
        # environment, so it is not listed here either (as AGENTGUARD_IMAGE is not).
        local name
        for name in $(compgen -e | grep '^AGENTGUARD_' | sort); do
            case $name in AGENTGUARD_IMAGE | AGENTGUARD_RESTORE_AGAIN | AGENTGUARD_ROLLBACK_TARGET) continue ;; esac
            printf 'export %s=%q\n' "$name" "${!name}"
        done
        printf 'export AGENTGUARD_IMAGE=%q\n' "$current"
        printf 'export AGENTGUARD_ROLLBACK_TARGET=%q\n' "$target"
        return 0
    fi
    echo "compose project:  $project"
    echo "state directory:  $state"
    echo "current:          $(show_release "$current" "$current_id")"
    echo "previous:         $(show_release "$previous" "$previous_id")"
    echo "pending rollback: $(show_release "$pending" "$pending_id")"
    if [ -n "$copy" ]; then
        echo "pending restore:  $copy, before the pending rollback; not restored yet"
    elif [ -n "$restored_from" ]; then
        echo "pending restore:  none; $restored_from is already restored for the pending rollback, which only switches"
    elif [ "$restoring_phase" = replacing ]; then
        echo "pending restore:  $restoring_copy into $restoring_release, replacing the ledger; the service is stopped: run the same restore again"
    elif [ "$restoring_phase" = restored ]; then
        echo "pending restore:  $restoring_copy into $restoring_release, ledger replaced; the same restore only starts the release and records it"
    else
        echo "pending restore:  none"
    fi
    echo "running:          ${running:-none}"
    echo "last change:      ${change:-none recorded}"
    case $mode in
        done) echo "rollback:         none; the interrupted rollback to $current is complete" ;;
        finish) echo "rollback:         would finish the interrupted rollback to $target" ;;
        recover) echo "rollback:         would return to $target, the last healthy release" ;;
        *)
            if [ -n "$target" ]; then
                echo "rollback:         would go back to $target"
            elif [ -n "$previous" ]; then
                echo "rollback:         none; $previous is already deployed"
            else
                echo "rollback:         none; no previous release is recorded"
            fi
            ;;
    esac
    if [ -n "$target" ]; then
        local now=""
        now=$(image_id "$target" 2>/dev/null) || now=""
        if [ -z "$target_id" ]; then
            echo "image check:      refused; $target has no recorded image ID"
        elif [ "$now" = "$target_id" ]; then
            echo "image check:      $target still names $target_id"
        else
            echo "image check:      refused; $target now names ${now:-no image}, not $target_id"
        fi
    fi
}

case ${1:-} in
    rollback)
        case $# in
            1) rollback ;;
            3) [ "$2" = --restore ] || usage; valid_copy "$3"; rollback "$3" ;;
            *) usage ;;
        esac
        ;;
    restore) [ $# -eq 2 ] || usage; valid_copy "$2"; restore "$2" ;;
    hold) shift; hold "$@" ;;
    status) [ $# -eq 1 ] || { [ $# -eq 2 ] && [ "$2" = --env ]; } || usage; status "${2:-}" ;;
    --check-version) [ $# -eq 2 ] || usage; check_version "$2" ;;
    v*) [ $# -eq 1 ] || usage; deploy "$1" ;;
    *) usage ;;
esac
