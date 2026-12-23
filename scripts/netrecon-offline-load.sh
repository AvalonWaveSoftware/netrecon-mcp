#!/usr/bin/env bash
set -euo pipefail
umask 077
unset BASH_ENV ENV CDPATH CONTAINERS_POLICY_JSON CONTAINERS_CONF CONTAINERS_CONF_OVERRIDE XDG_CONFIG_HOME XDG_DATA_HOME REGISTRY_AUTH_FILE
export HOME="/root" PATH="/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL="C" IFS=$' \t\n'

fail() { printf '%s\n' "$*" >&2; exit 1; }
check_ancestors() {
    local path="$1" dir metadata uid gid mode
    [[ "$path" == /* && "$path" != *'/../'* && "$path" != */.. && "$path" != *'/./'* && "$path" != */. ]] || fail "Invalid path"
    dir="${path%/*}"; [[ -n "$dir" ]] || dir=/
    while :; do
        [[ ! -L "$dir" && -d "$dir" ]] || fail "Untrusted directory: $dir"
        metadata="$(stat -c '%u %g %a' -- "$dir")" || fail "Cannot stat directory: $dir"
        read -r uid gid mode <<< "$metadata"
        [[ "$uid" == 0 && "$gid" == 0 && "$mode" =~ ^[0-7]+$ ]] || fail "Untrusted directory: $dir"
        (( (8#$mode & 0022) == 0 )) || fail "Writable directory: $dir"
        [[ "$dir" == / ]] && break
        dir="${dir%/*}"; [[ -n "$dir" ]] || dir=/
    done
}
check_file() {
    local path="$1" metadata uid gid mode
    check_ancestors "$path"
    [[ ! -L "$path" && -f "$path" && -r "$path" ]] || fail "Untrusted file: $path"
    metadata="$(stat -c '%u %g %a' -- "$path")" || fail "Cannot stat file: $path"
    read -r uid gid mode <<< "$metadata"
    [[ "$uid" == 0 && "$gid" == 0 && "$mode" =~ ^[0-7]+$ ]] || fail "Untrusted file: $path"
    (( (8#$mode & 0022) == 0 )) || fail "Writable file: $path"
}
[[ "$(id -u)" == 0 ]] || fail "Root is required"
[[ "$#" == 4 ]] || fail "Usage: netrecon-offline-load.sh <staging_archive_path> <expected_archive_sha256> <expected_manifest_digest> <expected_image_id>"
source_path="$1"
expected_hash="$2"
expected_digest_arg="$3"
expected_id_arg="$4"
[[ "$expected_hash" =~ ^[0-9a-f]{64}$ && "$expected_digest_arg" =~ ^(sha256:)?[0-9a-f]{64}$ && "$expected_id_arg" =~ ^(sha256:)?[0-9a-f]{64}$ ]] || fail "Invalid hash, manifest digest, or image ID"
expected_digest="${expected_digest_arg#sha256:}"
expected_id="${expected_id_arg#sha256:}"
offline_dir=/var/lib/netrecon-mcp/offline
archive="$offline_dir/netrecon-mcp.ociarchive"
lockfile="$offline_dir/.netrecon-offline-load.lock"
[[ "$source_path" == /* && ! -L "$source_path" && -f "$source_path" && -r "$source_path" ]] || fail "Invalid staging archive"
[[ "$source_path" != "$archive" && ! "$source_path" -ef "$archive" ]] || fail "Staging archive is the destination"
[[ "$source_path" != "$lockfile" && ! "$source_path" -ef "$lockfile" ]] || fail "Staging archive is the lockfile"
check_ancestors "$archive"
[[ "$(stat -c '%u:%g:%a' -- "$offline_dir")" == 0:0:700 ]] || fail "Offline directory must be root-owned and mode 0700"
check_file /etc/containers/policy.json
[[ ! -L "$lockfile" ]] || fail "Untrusted lockfile"
if [[ -e "$lockfile" ]]; then
    [[ -f "$lockfile" ]] || fail "Untrusted lockfile"
fi
exec 9>"$lockfile"
flock -n 9 || fail "Offline load lock is already held"
tmp=''
cleanup() {
    local status=$? failed=0
    trap - EXIT
    if [[ -n "$tmp" ]]; then rm -f -- "$tmp" || failed=1; fi
    rm -f -- "$archive" || failed=1
    if (( failed )); then
        printf '%s\n' 'Archive cleanup failed' >&2
        status=1
    fi
    exit "$status"
}
trap cleanup EXIT
tmp="$(mktemp -- "$offline_dir/.netrecon-mcp.XXXXXXXX")" || fail "Cannot create staging file"
cat -- "$source_path" > "$tmp"
actual_hash="$(sha256sum -- "$tmp")"; actual_hash="${actual_hash%% *}"
[[ "$actual_hash" == "$expected_hash" ]] || fail "Archive SHA-256 mismatch"
mv -f -- "$tmp" "$archive"
tmp=''
load_output="$(podman load --signature-policy /etc/containers/policy.json -i "$archive")" || fail "Image load failed"
loaded_ids=()
cleanup_loaded_images() {
    local id
    (( ${#loaded_ids[@]} )) || return 0
    for id in "${loaded_ids[@]}"; do
        podman rmi --force -- "$id" >/dev/null 2>&1 || true
    done
}
loaded_refs=()
invalid_ref=0
while IFS= read -r line; do
    case "$line" in
        'Loaded image: '*) ref="${line#Loaded image: }" ;;
        'Loaded image(s): '*) ref="${line#Loaded image(s): }" ;;
        *) continue ;;
    esac
    if [[ -z "$ref" || "$ref" == -* ]]; then
        invalid_ref=1
        continue
    fi
    loaded_refs+=("$ref")
done <<< "$load_output"
if (( ${#loaded_refs[@]} == 0 )); then
    if (( invalid_ref )); then
        fail "Invalid loaded image reference"
    fi
    fail "No loaded image could be verified"
fi
mismatch=0
for ref in "${loaded_refs[@]}"; do
    if ! image_id="$(podman image inspect --format '{{.Id}}' -- "$ref" 2>/dev/null)"; then
        mismatch=1
        continue
    fi
    if [[ "$image_id" =~ ^(sha256:)?[0-9a-f]{64}$ ]]; then
        loaded_ids+=("$image_id")
    else
        mismatch=1
        continue
    fi
    if [[ "$image_id" != "sha256:$expected_id" ]]; then
        mismatch=1
    fi
done
if (( invalid_ref )); then
    cleanup_loaded_images
    fail "Invalid loaded image reference"
fi
if (( mismatch )); then
    cleanup_loaded_images
    fail "Loaded image ID mismatch"
fi
target_ref="ghcr.io/avalonwavesoftware/netrecon-mcp@sha256:${expected_digest}"
resolved_id="$(podman image inspect --format '{{.Id}}' -- "$target_ref" 2>/dev/null)" || {
    cleanup_loaded_images
    fail "Pinned GHCR manifest digest does not resolve locally"
}
if [[ ! "$resolved_id" =~ ^(sha256:)?[0-9a-f]{64}$ || "${resolved_id#sha256:}" != "$expected_id" ]]; then
    cleanup_loaded_images
    fail "Pinned GHCR manifest digest resolved to unexpected image ID"
fi
printf 'Verified manifest digest: sha256:%s\nVerified image ID: sha256:%s\n' "$expected_digest" "$expected_id"
