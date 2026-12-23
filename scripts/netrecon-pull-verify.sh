#!/usr/bin/bash -p
# Invoke as root with a clean environment, e.g.: env -i /usr/local/libexec/netrecon/netrecon-pull-verify.sh ... (or sudo with env_reset).
set -euo pipefail
umask 077
unset BASH_ENV ENV CDPATH CONTAINERS_POLICY_JSON CONTAINERS_CONF CONTAINERS_CONF_OVERRIDE XDG_CONFIG_HOME XDG_DATA_HOME REGISTRY_AUTH_FILE
export HOME="/root" PATH="/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL="C" IFS=$' \t\n'

fail() { printf '%s\n' "$*" >&2; exit 1; }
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
[[ "$(id -u)" == 0 ]] || fail "Root is required"
[[ "$#" == 1 ]] || fail "Usage: netrecon-pull-verify.sh <image_ref>"
IMAGE_REF="$1"
[[ "$IMAGE_REF" =~ ^ghcr\.io/avalonwavesoftware/netrecon-mcp@sha256:[0-9a-f]{64}$ ]] || fail "Invalid image reference"
check_file /etc/containers/policy.json
check_file /etc/containers/registries.d/netrecon-mcp.yaml
check_file /etc/containers/keys/netrecon-mcp-cosign.pub
podman pull --signature-policy /etc/containers/policy.json -- "$IMAGE_REF"
inspection="$(podman image inspect --format '{{.Digest}} {{.Id}}' -- "$IMAGE_REF")" || fail "Image inspection failed"
read -r digest image_id extra <<< "$inspection"
[[ "$digest" == "${IMAGE_REF##*@}" && "$image_id" =~ ^sha256:[0-9a-f]{64}$ && -z "${extra:-}" ]] || fail "Image digest or ID verification failed"
printf 'Verified digest: %s\nImage ID: %s\n' "$digest" "$image_id"
