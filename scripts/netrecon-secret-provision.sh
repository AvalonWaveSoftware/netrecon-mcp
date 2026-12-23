#!/usr/bin/bash -p
# Invoke as root with a clean environment, e.g.: env -i /usr/local/libexec/netrecon/netrecon-secret-provision.sh ... (or sudo with env_reset).
set -euo pipefail
umask 077
unset BASH_ENV ENV CDPATH CONTAINERS_POLICY_JSON CONTAINERS_CONF CONTAINERS_CONF_OVERRIDE CONTAINERS_REGISTRIES_CONF CONTAINERS_STORAGE_CONF STORAGE_DRIVER STORAGE_OPTS REGISTRY_AUTH_FILE TMPDIR XDG_CONFIG_HOME XDG_DATA_HOME XDG_RUNTIME_DIR CONTAINER_HOST CONTAINER_CONNECTION CONTAINER_SSHKEY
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
[[ "$(id -u)" == 0 ]] || fail "Root is required"
file=''; restart=0
while (( $# )); do
    case "$1" in
        --file) [[ -z "$file" && "$#" -ge 2 && -n "$2" ]] || fail "Invalid --file"; file="$2"; shift 2 ;;
        --restart) [[ "$restart" == 0 ]] || fail "Duplicate --restart"; restart=1; shift ;;
        *) fail "Usage: netrecon-secret-provision.sh [--file <0600_token_file>] [--restart]" ;;
    esac
done
if [[ -n "$file" ]]; then
    if [[ "$file" != /* ]]; then
        file="$(pwd -P)/$file"
    fi
    check_ancestors "$file"
    [[ ! -L "$file" && -f "$file" && -r "$file" && "$(stat -c '%u:%g:%a' -- "$file")" == 0:0:600 ]] || fail "Invalid token file"
    exec 3< "$file"
else
    exec 3<&0
fi
tmp=''
cleanup() {
    local status=$?
    trap - EXIT
    if [[ -n "$tmp" ]]; then
        rm -f -- "$tmp" || status=1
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
tmp="$(mktemp -- /tmp/netrecon-secret.XXXXXXXX)" || fail "Cannot create temporary file"
head -c 515 <&3 > "$tmp"
exec 3<&-
python3 - "$tmp" <<'PYCODE' || fail "Invalid token"
from collections import Counter
import math
import sys

path = sys.argv[1]
with open(path, "rb") as source:
    token = source.read()
if token.endswith(b"\r\n"):
    token = token[:-2]
elif token.endswith(b"\n"):
    token = token[:-1]
if (not 43 <= len(token) <= 512 or any(c < 33 or c > 126 for c in token)
        or len(set(token)) < 12):
    sys.exit(1)
entropy = -sum((c / len(token)) * math.log2(c / len(token))
               for c in Counter(token).values())
if entropy < 3.0:
    sys.exit(1)
with open(path, "wb") as target:
    target.write(token)
PYCODE
help_output="$(podman secret create --help)" || fail "Cannot inspect secret command capabilities"
if grep -q -- '--replace' <<< "$help_output"; then
    podman secret create --replace netrecon_token - < "$tmp" > /dev/null || fail "Secret provisioning failed"
else
    podman secret rm --ignore netrecon_token > /dev/null || fail "Secret removal failed"
    podman secret create netrecon_token - < "$tmp" > /dev/null || fail "Secret provisioning failed"
fi
if (( restart )); then
    active=0
    for service in netrecon-mcp.service netrecon-mcp-host.service; do
        if systemctl is-active --quiet -- "$service"; then
            systemctl restart -- "$service" || fail "Service restart failed"
            active=1
        fi
    done
    [[ "$active" == 1 ]] || fail "No NetRecon service is active"
fi
printf '%s\n' 'Secret provisioned successfully'
