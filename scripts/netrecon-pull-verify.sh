#!/usr/bin/bash -p
# Invoke as root with a clean environment, e.g.: env -i /usr/local/libexec/netrecon/netrecon-pull-verify.sh ... (or sudo with env_reset).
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
    dir="${path%/*}"
    [[ -n "$dir" ]] || dir=/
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
[[ "$(id -u)" == 0 ]] || fail "Root is required"
[[ "$#" == 1 ]] || fail "Usage: netrecon-pull-verify.sh <image_ref>"
IMAGE_REF="$1"
[[ "$IMAGE_REF" =~ ^ghcr\.io/avalonwavesoftware/netrecon-mcp@sha256:[0-9a-f]{64}$ ]] || fail "Invalid image reference"
check_file /etc/containers/policy.json
check_file /etc/containers/registries.d/netrecon-mcp.yaml
check_file /etc/containers/keys/netrecon-mcp-cosign.pub
image_lockfile=/run/lock/netrecon-image.lock
check_ancestors "$image_lockfile"
[[ ! -L "$image_lockfile" ]] || fail "Untrusted image store lockfile"
if [[ ! -e "$image_lockfile" ]]; then
    ( set -o noclobber; : > "$image_lockfile" ) 2>/dev/null || fail "Untrusted image store lockfile"
fi
[[ ! -L "$image_lockfile" && -f "$image_lockfile" && "$(stat -c '%u:%g:%a' -- "$image_lockfile")" == 0:0:600 ]] || fail "Untrusted image store lockfile"
exec 8<>"$image_lockfile"
[[ ! -L "$image_lockfile" && -f "/proc/$$/fd/8" && "$image_lockfile" -ef "/proc/$$/fd/8" && "$(stat -Lc '%u:%g:%a' -- "/proc/$$/fd/8")" == 0:0:600 ]] || fail "Untrusted image store lockfile"
flock -w 30 8 || fail "Timed out waiting for image store lock"
podman pull --signature-policy /etc/containers/policy.json -- "$IMAGE_REF"
inspection="$(podman image inspect --format '{{.Digest}} {{.Id}}' -- "$IMAGE_REF")" || fail "Image inspection failed"
[[ "$inspection" != *$'\n'* ]] || fail "Image digest or ID verification failed"
read -r digest image_id extra <<< "$inspection"
expected_digest="${IMAGE_REF##*@sha256:}"
norm_digest="$(normalize_sha256 "${digest:-}")" || fail "Image digest or ID verification failed"
norm_image_id="$(normalize_sha256 "${image_id:-}")" || fail "Image digest or ID verification failed"
[[ "$norm_digest" == "$expected_digest" && -z "${extra:-}" ]] || fail "Image digest or ID verification failed"
write_pin_marker "$norm_digest" "$norm_image_id"
printf 'Verified digest: sha256:%s\nImage ID: sha256:%s\n' "$norm_digest" "$norm_image_id"
