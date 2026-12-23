#!/usr/bin/bash -p
# Invoke as root with a clean environment, e.g.: env -i /usr/local/libexec/netrecon/netrecon-offline-load.sh ... (or sudo with env_reset).
set -euo pipefail
umask 077
unset BASH_ENV ENV CDPATH CONTAINERS_POLICY_JSON CONTAINERS_CONF CONTAINERS_CONF_OVERRIDE CONTAINERS_REGISTRIES_CONF CONTAINERS_STORAGE_CONF STORAGE_DRIVER STORAGE_OPTS REGISTRY_AUTH_FILE TMPDIR XDG_CONFIG_HOME XDG_DATA_HOME XDG_RUNTIME_DIR CONTAINER_HOST CONTAINER_CONNECTION CONTAINER_SSHKEY
export HOME="/root" PATH="/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL="C" IFS=$' \t\n'

fail() { printf '%s\n' "$*" >&2; exit 1; }
normalize_sha256() {
    [[ "$#" == 1 && "$1" =~ ^(sha256:)?[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "${1#sha256:}"
}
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
[[ "$expected_hash" =~ ^[0-9a-f]{64}$ ]] || fail "Invalid hash, manifest digest, or image ID"
expected_digest="$(normalize_sha256 "$expected_digest_arg")" || fail "Invalid hash, manifest digest, or image ID"
expected_id="$(normalize_sha256 "$expected_id_arg")" || fail "Invalid hash, manifest digest, or image ID"
offline_dir=/var/lib/netrecon-mcp/offline
archive="$offline_dir/netrecon-mcp.ociarchive"
lockfile="$offline_dir/.netrecon-offline-load.lock"
image_lockfile=/run/lock/netrecon-image.lock
[[ "$source_path" == /* ]] || fail "Invalid staging archive"
[[ "$source_path" != "$archive" && ! "$source_path" -ef "$archive" ]] || fail "Staging archive is the destination"
[[ "$source_path" != "$lockfile" && ! "$source_path" -ef "$lockfile" ]] || fail "Staging archive is the lockfile"
[[ "$source_path" != "$image_lockfile" && ! "$source_path" -ef "$image_lockfile" ]] || fail "Staging archive is the image store lockfile"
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
manifest_file=''
loaded_unverified=0
cleanup() {
    local status=$? failed=0
    trap - EXIT
    if [[ "${loaded_unverified:-0}" == 1 ]]; then
        cleanup_newly_loaded_images || true
    fi
    if [[ -n "$tmp" ]]; then rm -f -- "$tmp" || failed=1; fi
    if [[ -n "$manifest_file" ]]; then rm -f -- "$manifest_file" || failed=1; fi
    if [[ -n "$archive" ]]; then rm -f -- "$archive" || failed=1; fi
    if (( failed )); then
        printf '%s\n' 'Archive cleanup failed' >&2
        status=1
    fi
    exit "$status"
}
on_signal() {
    local sig="$1"
    trap - INT TERM HUP
    exit $((128 + sig))
}
trap cleanup EXIT
trap 'on_signal 2' INT
trap 'on_signal 15' TERM
trap 'on_signal 1' HUP
tmp="$(mktemp -- "$offline_dir/.netrecon-mcp.XXXXXXXX")" || fail "Cannot create staging file"
python3 - "$source_path" "$tmp" <<'PYCODE' || fail "Invalid staging archive"
import os
import stat
import sys

try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source, open(sys.argv[2], "wb") as target:
        info = os.fstat(source.fileno())
        limit = 2147483648
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("Invalid archive")
        total = 0
        while chunk := source.read(1024 * 1024):
            total += len(chunk)
            if total > limit:
                raise ValueError("Archive too large")
            target.write(chunk)
except (OSError, ValueError):
    try:
        os.unlink(sys.argv[2])
    except OSError:
        pass
    sys.exit(1)
PYCODE
actual_hash="$(sha256sum -- "$tmp")"; actual_hash="${actual_hash%% *}"
[[ "$actual_hash" == "$expected_hash" ]] || fail "Archive SHA-256 mismatch"
mv -f -- "$tmp" "$archive"
tmp=''
manifest_file="$(mktemp -- "$offline_dir/.netrecon-manifest.XXXXXXXX")" || fail "Cannot create manifest file"
skopeo inspect --raw --policy /etc/containers/policy.json "oci-archive:$archive" > "$manifest_file" || fail "Archive manifest inspection failed"
archive_manifest_digest="$(sha256sum -- "$manifest_file")"
archive_manifest_digest="${archive_manifest_digest%% *}"
[[ "$archive_manifest_digest" == "$expected_digest" ]] || fail "Archive manifest digest mismatch"
archive_id="$(python3 -c 'import json, re, sys; d = json.load(sys.stdin)["config"]["digest"]; assert re.fullmatch(r"sha256:[0-9a-f]{64}", d); print(d[7:])' < "$manifest_file")" || fail "Invalid archive config digest"
[[ "$archive_id" == "$expected_id" ]] || fail "Archive image ID mismatch"
check_ancestors "$image_lockfile"
[[ ! -L "$image_lockfile" ]] || fail "Untrusted image store lockfile"
if [[ ! -e "$image_lockfile" ]]; then
    ( set -o noclobber; : > "$image_lockfile" ) 2>/dev/null || fail "Untrusted image store lockfile"
fi
[[ ! -L "$image_lockfile" && -f "$image_lockfile" && "$(stat -c '%u:%g:%a' -- "$image_lockfile")" == 0:0:600 ]] || fail "Untrusted image store lockfile"
exec 8<>"$image_lockfile"
[[ ! -L "$image_lockfile" && -f "/proc/$$/fd/8" && "$image_lockfile" -ef "/proc/$$/fd/8" && "$(stat -Lc '%u:%g:%a' -- "/proc/$$/fd/8")" == 0:0:600 ]] || fail "Untrusted image store lockfile"
flock -w 30 8 || fail "Timed out waiting for image store lock"
declare -A preexisting_ids=()
preexisting_output="$(podman images --no-trunc -q)" || fail "Cannot list existing images"
while IFS= read -r existing_id; do
    [[ -n "$existing_id" ]] || continue
    norm_existing_id="$(normalize_sha256 "$existing_id")" || fail "Invalid existing image ID"
    preexisting_ids["$norm_existing_id"]=1
done <<< "$preexisting_output"
loaded_ids=()
cleanup_newly_loaded_images() {
    local id failed=0
    local -a rollback_ids=("$archive_id")
    for id in "${rollback_ids[@]}"; do
        if [[ -n "$id" && -z "${preexisting_ids[$id]+x}" ]]; then
            if ! podman rmi --force -- "$id" >/dev/null; then
                printf 'Image cleanup failed for %s\n' "$id" >&2
                failed=1
            fi
        fi
    done
    return "$failed"
}
fail_after_load() {
    local msg="$1"
    if ! cleanup_newly_loaded_images; then
        loaded_unverified=0
        fail "$msg (image cleanup also failed)"
    fi
    loaded_unverified=0
    fail "$msg"
}
loaded_unverified=1
if ! load_output="$(podman load --signature-policy /etc/containers/policy.json -i "$archive")"; then
    fail_after_load "Image load failed"
fi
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
        fail_after_load "Invalid loaded image reference"
    fi
    fail_after_load "No loaded image could be verified"
fi
mismatch=0
verified_expected_id=0
for ref in "${loaded_refs[@]}"; do
    if ! raw_image_id="$(podman image inspect --format '{{.Id}}' -- "$ref" 2>/dev/null)"; then
        mismatch=1
        continue
    fi
    if ! image_id="$(normalize_sha256 "$raw_image_id")"; then
        mismatch=1
        continue
    fi
    loaded_ids+=("$image_id")
    if [[ "$image_id" == "$expected_id" ]]; then
        verified_expected_id=1
    else
        mismatch=1
    fi
done
if (( invalid_ref )); then
    fail_after_load "Invalid loaded image reference"
fi
if (( mismatch || ! verified_expected_id )); then
    fail_after_load "Loaded image ID mismatch"
fi
target_ref="ghcr.io/avalonwavesoftware/netrecon-mcp@sha256:${expected_digest}"
if ! raw_resolved_id="$(podman image inspect --format '{{.Id}}' -- "$target_ref" 2>/dev/null)"; then
    fail_after_load "Pinned GHCR manifest digest does not resolve locally"
fi
if ! resolved_id="$(normalize_sha256 "$raw_resolved_id")"; then
    fail_after_load "Pinned GHCR manifest digest resolved to unexpected image ID"
fi
if [[ "$resolved_id" != "$expected_id" || "$verified_expected_id" != 1 ]]; then
    fail_after_load "Pinned GHCR manifest digest resolved to unexpected image ID"
fi
loaded_unverified=0
rm -f -- "$manifest_file" "$archive" || fail "Archive cleanup failed"
manifest_file=''
archive=''
write_pin_marker() (
    local marker=/var/lib/netrecon-mcp/image-pinned dir temp
    dir="${marker%/*}"
    check_ancestors "$dir"
    if [[ ! -e "$dir" && ! -L "$dir" ]]; then
        mkdir -m 0755 -- "$dir" || fail "Cannot create marker directory"
        chown 0:0 -- "$dir" || fail "Cannot set marker directory ownership"
    fi
    check_ancestors "$marker"
    [[ ! -L "$marker" ]] || fail "Untrusted image pin marker"
    temp="$(mktemp -- "$dir/.image-pinned.XXXXXXXX")" || fail "Cannot create image pin marker"
    trap 'rm -f -- "$temp"' EXIT
    printf 'sha256:%s sha256:%s\n' "$1" "$2" > "$temp" || fail "Cannot write image pin marker"
    chmod 0644 -- "$temp" || fail "Cannot set image pin marker permissions"
    [[ ! -L "$marker" ]] || fail "Untrusted image pin marker"
    mv -fT -- "$temp" "$marker" || fail "Cannot install image pin marker"
)
write_pin_marker "$expected_digest" "$expected_id"
printf 'Verified manifest digest: sha256:%s\nVerified image ID: sha256:%s\n' "$expected_digest" "$expected_id"
