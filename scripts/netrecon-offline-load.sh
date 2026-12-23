#!/usr/bin/env bash
set -euo pipefail
umask 077
unset CONTAINERS_POLICY_JSON CONTAINERS_CONF CONTAINERS_CONF_OVERRIDE XDG_CONFIG_HOME XDG_DATA_HOME REGISTRY_AUTH_FILE
export PATH="/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL="C"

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
[[ "$#" == 3 ]] || fail "Usage: netrecon-offline-load.sh <staging_archive_path> <expected_sha256> <expected_image_id>"
source_path="$1"; expected_hash="$2"; expected_id="${3#sha256:}"
offline_dir=/var/lib/netrecon-mcp/offline
archive="$offline_dir/netrecon-mcp.ociarchive"
[[ "$2" =~ ^[0-9a-f]{64}$ && "$3" =~ ^(sha256:)?[0-9a-f]{64}$ ]] || fail "Invalid hash or image ID"
[[ "$source_path" == /* && ! -L "$source_path" && -f "$source_path" && -r "$source_path" ]] || fail "Invalid staging archive"
[[ "$source_path" != "$archive" && ! "$source_path" -ef "$archive" ]] || fail "Staging archive is the destination"
check_ancestors "$archive"
[[ "$(stat -c '%u:%g:%a' -- "$offline_dir")" == 0:0:700 ]] || fail "Offline directory must be root-owned and mode 0700"
check_file /etc/containers/policy.json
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
load_output="$(podman load -i "$archive")" || fail "Image load failed"
found=0
while IFS= read -r line; do
    case "$line" in
        'Loaded image: '*) ref="${line#Loaded image: }" ;;
        'Loaded image(s): '*) ref="${line#Loaded image(s): }" ;;
        *) continue ;;
    esac
    [[ -n "$ref" && "$ref" != -* ]] || fail "Invalid loaded image reference"
    image_id="$(podman image inspect --format '{{.Id}}' -- "$ref")" || fail "Loaded image inspection failed"
    [[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "Invalid loaded image ID"
    [[ "${image_id#sha256:}" == "$expected_id" ]] || fail "Loaded image ID mismatch"
    found=1
done <<< "$load_output"
[[ "$found" == 1 ]] || fail "No loaded image could be verified"
printf 'Verified image ID: sha256:%s\n' "$expected_id"
