"""Cycle 8 remediation tests for NR-H7-H1, NR-H7-L2, NR-H7-L3, NR-H7-L4, and Butane sync."""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import signal
import stat
import subprocess
import textwrap
import time
from pathlib import Path
from typing import Any

import pytest

try:
    import yaml
except ImportError:  # pragma: no cover - fallback when PyYAML is not installed
    yaml = None

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
PULL_SCRIPT = SCRIPTS_DIR / "netrecon-pull-verify.sh"
OFFLINE_SCRIPT = SCRIPTS_DIR / "netrecon-offline-load.sh"
SECRET_SCRIPT = SCRIPTS_DIR / "netrecon-secret-provision.sh"
ALL_SCRIPTS = [PULL_SCRIPT, OFFLINE_SCRIPT, SECRET_SCRIPT]
BUTANE = ROOT / "deploy/fcos/netrecon-mcp.bu"
REPO = "ghcr.io/avalonwavesoftware/netrecon-mcp"

EXPANDED_UNSET_VARS = {
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "CONTAINERS_POLICY_JSON",
    "CONTAINERS_CONF",
    "CONTAINERS_CONF_OVERRIDE",
    "CONTAINERS_REGISTRIES_CONF",
    "CONTAINERS_STORAGE_CONF",
    "STORAGE_DRIVER",
    "STORAGE_OPTS",
    "REGISTRY_AUTH_FILE",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "CONTAINER_HOST",
    "CONTAINER_CONNECTION",
    "CONTAINER_SSHKEY",
}


def _parse_butane() -> dict[str, Any]:
    text = BUTANE.read_text()
    if yaml is not None:
        parsed = yaml.safe_load(text)
        assert isinstance(parsed, dict)
        return parsed

    match = re.search(r"(?ms)^  files:\n(.*?)(?=^  [a-z]+:|\Z)", text)
    assert match
    entries: list[dict[str, Any]] = []
    for block in re.split(r"(?m)^    - path: ", match.group(1))[1:]:
        path, _, rest = block.partition("\n")
        mode_match = re.search(r"(?m)^      mode: ([0-7]+)$", rest)
        user_match = re.search(r"(?m)^      user:\n        name: (\S+)$", rest)
        group_match = re.search(r"(?m)^      group:\n        name: (\S+)$", rest)
        assert mode_match and user_match and group_match
        item: dict[str, Any] = {
            "path": path.strip(),
            "mode": int(mode_match.group(1), 8),
            "user": {"name": user_match.group(1)},
            "group": {"name": group_match.group(1)},
        }
        if re.search(r"(?m)^      overwrite: true$", rest):
            item["overwrite"] = True
        if "        inline: |\n" in rest:
            inline = rest.split("        inline: |\n", 1)[1]
            item["contents"] = {"inline": textwrap.dedent(inline)}
        entries.append(item)
    return {"storage": {"files": entries}}


def _write_stub_tool(mock_bin: Path, name: str, log_file: Path, body: str) -> Path:
    stub = mock_bin / name
    stub.write_text(
        "#!/usr/bin/bash\n"
        "set -euo pipefail\n"
        f'printf "{name} %s\\n" "$*" >> "{log_file}"\n'
        f"{body}\n"
    )
    stub.chmod(0o755)
    return stub


def _make_testable_pull_script(
    tmp_path: Path,
    mock_bin: Path,
    image_lockfile: Path,
    *,
    lock_wait: int = 30,
) -> Path:
    """Adapt netrecon-pull-verify.sh for unprivileged unit execution in tmp_path."""
    script_text = PULL_SCRIPT.read_text()
    replacements = [
        (
            'export HOME="/root" PATH="/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL="C" IFS=$\' \\t\\n\'',
            (
                f'export HOME="{tmp_path}" '
                f'PATH="{mock_bin}:/usr/sbin:/usr/bin:/sbin:/bin" '
                'LC_ALL="C" IFS=$\' \\t\\n\''
            ),
        ),
        (
            '[[ "$(id -u)" == 0 ]] || fail "Root is required"',
            ": # root check bypassed for unprivileged test harness",
        ),
        (
            "check_file /etc/containers/policy.json",
            ": # policy check bypassed for unit test",
        ),
        (
            "check_file /etc/containers/registries.d/netrecon-mcp.yaml",
            ": # registries.d check bypassed for unit test",
        ),
        (
            "check_file /etc/containers/keys/netrecon-mcp-cosign.pub",
            ": # cosign pubkey check bypassed for unit test",
        ),
        (
            "image_lockfile=/run/lock/netrecon-image.lock",
            f'image_lockfile="{image_lockfile}"',
        ),
        (
            'check_ancestors "$image_lockfile"',
            ": # image lock ancestor check bypassed under /tmp",
        ),
    ]
    if lock_wait != 30:
        replacements.append(
            (
                'flock -w 30 8 || fail "Timed out waiting for image store lock"',
                f'flock -w {lock_wait} 8 || fail "Timed out waiting for image store lock"',
            )
        )
    for old, new in replacements:
        assert old in script_text, f"Expected snippet missing from pull script: {old}"
        script_text = script_text.replace(old, new, 1)

    script_text = script_text.replace(
        "marker=/var/lib/netrecon-mcp/image-pinned",
        f'marker="{tmp_path / "pin" / "image-pinned"}"',
    )
    script_text = script_text.replace('chown 0:0 -- "$dir"', ': # unprivileged test')
    script_text = script_text.replace('check_ancestors "$dir"', ': # temporary test directory')
    script_text = script_text.replace('check_ancestors "$marker"', ': # temporary test directory')

    script_text = script_text.replace("0:0:600", f"{os.getuid()}:{os.getgid()}:600")

    adapted = tmp_path / "netrecon-pull-verify-test.sh"
    adapted.write_text(script_text)
    adapted.chmod(0o755)
    return adapted


def _make_testable_offline_script(
    tmp_path: Path,
    mock_bin: Path,
    offline_dir: Path,
    image_lockfile: Path,
    *,
    lock_wait: int = 30,
) -> Path:
    """Adapt netrecon-offline-load.sh for unprivileged unit execution in tmp_path."""
    script_text = OFFLINE_SCRIPT.read_text()
    replacements = [
        (
            'export HOME="/root" PATH="/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL="C" IFS=$\' \\t\\n\'',
            (
                f'export HOME="{tmp_path}" '
                f'PATH="{mock_bin}:/usr/sbin:/usr/bin:/sbin:/bin" '
                'LC_ALL="C" IFS=$\' \\t\\n\''
            ),
        ),
        (
            "offline_dir=/var/lib/netrecon-mcp/offline",
            f'offline_dir="{offline_dir}"',
        ),
        (
            "image_lockfile=/run/lock/netrecon-image.lock",
            f'image_lockfile="{image_lockfile}"',
        ),
        (
            '[[ "$(id -u)" == 0 ]] || fail "Root is required"',
            ": # root check bypassed for unprivileged test harness",
        ),
        (
            'check_ancestors "$archive"',
            ": # archive ancestor check bypassed under /tmp",
        ),
        (
            '[[ "$(stat -c \'%u:%g:%a\' -- "$offline_dir")" == 0:0:700 ]] || '
            'fail "Offline directory must be root-owned and mode 0700"',
            '[[ "$(stat -c \'%a\' -- "$offline_dir")" == 700 ]] || '
            'fail "Offline directory must be mode 0700"',
        ),
        (
            "check_file /etc/containers/policy.json",
            ": # policy file check bypassed for unit test",
        ),
        (
            'check_ancestors "$image_lockfile"',
            ": # image lock ancestor check bypassed under /tmp",
        ),
    ]
    if lock_wait != 30:
        replacements.append(
            (
                'flock -w 30 8 || fail "Timed out waiting for image store lock"',
                f'flock -w {lock_wait} 8 || fail "Timed out waiting for image store lock"',
            )
        )
    for old, new in replacements:
        assert old in script_text, f"Expected snippet missing from offline script: {old}"
        script_text = script_text.replace(old, new, 1)

    script_text = script_text.replace(
        "marker=/var/lib/netrecon-mcp/image-pinned",
        f'marker="{tmp_path / "pin" / "image-pinned"}"',
    )
    script_text = script_text.replace('chown 0:0 -- "$dir"', ': # unprivileged test')
    script_text = script_text.replace('check_ancestors "$dir"', ': # temporary test directory')
    script_text = script_text.replace('check_ancestors "$marker"', ': # temporary test directory')

    script_text = script_text.replace("0:0:600", f"{os.getuid()}:{os.getgid()}:600")

    adapted = tmp_path / "netrecon-offline-load-test.sh"
    adapted.write_text(script_text)
    adapted.chmod(0o755)
    return adapted


def _make_testable_secret_script(
    tmp_path: Path,
    mock_bin: Path,
    secret_tmp_dir: Path,
) -> Path:
    """Adapt netrecon-secret-provision.sh for unprivileged unit execution in tmp_path."""
    script_text = SECRET_SCRIPT.read_text()
    replacements = [
        (
            'export HOME="/root" PATH="/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL="C" IFS=$\' \\t\\n\'',
            (
                f'export HOME="{tmp_path}" '
                f'PATH="{mock_bin}:/usr/sbin:/usr/bin:/sbin:/bin" '
                'LC_ALL="C" IFS=$\' \\t\\n\''
            ),
        ),
        (
            '[[ "$(id -u)" == 0 ]] || fail "Root is required"',
            ": # root check bypassed for unprivileged test harness",
        ),
        (
            'tmp="$(mktemp -- /tmp/netrecon-secret.XXXXXXXX)" || '
            'fail "Cannot create temporary file"',
            f'tmp="$(mktemp -- "{secret_tmp_dir}/netrecon-secret.XXXXXXXX")" || '
            'fail "Cannot create temporary file"',
        ),
    ]
    for old, new in replacements:
        assert old in script_text, f"Expected snippet missing from secret script: {old}"
        script_text = script_text.replace(old, new, 1)

    adapted = tmp_path / "netrecon-secret-provision-test.sh"
    adapted.write_text(script_text)
    adapted.chmod(0o755)
    return adapted


def _wait_for_path(path: Path, timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.02)
    raise AssertionError(f"Timed out waiting for {path}")


# ---------------------------------------------------------------------------
# NR-H7-H1: netrecon-pull-verify.sh digest & Image ID normalization
# ---------------------------------------------------------------------------


def test_h1_pull_verify_defines_normalize_sha256_and_strict_ref_regex() -> None:
    """NR-H7-H1: pull helper defines normalize_sha256 and enforces strict GHCR digest ref."""
    text = PULL_SCRIPT.read_text()
    assert "normalize_sha256()" in text
    assert '[[ "$#" == 1 && "$1" =~ ^(sha256:)?[0-9a-f]{64}$ ]] || return 1' in text
    assert (
        '[[ "$IMAGE_REF" =~ ^ghcr\\.io/avalonwavesoftware/netrecon-mcp@sha256:[0-9a-f]{64}$ ]]'
        in text
    )
    assert "Verified digest: sha256:%s\\nImage ID: sha256:%s\\n" in text


@pytest.mark.parametrize(
    ("reported_digest", "reported_id"),
    [
        (f"sha256:{'a' * 64}", "b" * 64),  # Podman 5.8.9 bare 64-hex {{.Id}}
        (f"sha256:{'a' * 64}", f"sha256:{'b' * 64}"),  # sha256:-prefixed {{.Id}}
        ("a" * 64, "b" * 64),  # bare digest + bare {{.Id}}
    ],
)
def test_h1_pull_verify_accepts_bare_and_prefixed_image_id(
    tmp_path: Path,
    reported_digest: str,
    reported_id: str,
) -> None:
    """NR-H7-H1: pull-verify accepts both bare 64-hex (Podman 5.8.9) and sha256:-prefixed IDs."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    calls_log = tmp_path / "calls.log"
    image_lock = tmp_path / "netrecon-image.lock"

    digest_hex = "a" * 64
    image_id_hex = "b" * 64
    image_ref = f"{REPO}@sha256:{digest_hex}"

    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            case "$1" in
                pull)
                    exit 0
                    ;;
                image)
                    printf '%s %s\\n' "{reported_digest}" "{reported_id}"
                    ;;
                *)
                    exit 2
                    ;;
            esac"""
        ),
    )

    adapted = _make_testable_pull_script(tmp_path, mock_bin, image_lock)
    result = subprocess.run(
        [str(adapted), image_ref],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == (
        f"Verified digest: sha256:{digest_hex}\nImage ID: sha256:{image_id_hex}\n"
    )
    calls = calls_log.read_text().splitlines()
    assert calls == [
        f"podman pull --signature-policy /etc/containers/policy.json -- {image_ref}",
        f"podman image inspect --format {{{{.Digest}}}} {{{{.Id}}}} -- {image_ref}",
    ]


@pytest.mark.parametrize(
    "inspect_output",
    [
        f"sha256:{'f' * 64} {'b' * 64}",  # mismatched digest
        f"sha256:{'a' * 64} {'b' * 63}",  # truncated image ID
        f"sha256:{'a' * 64} {'B' * 64}",  # uppercase hex image ID
        f"sha256:{'a' * 64} sha256:malformed",  # non-hex image ID
        f"sha256:{'a' * 64}",  # missing image ID
        f"sha256:{'a' * 64} {'b' * 64} extra-token",  # unexpected trailing field
        f"sha256:{'a' * 64} {'b' * 64}\nextra-line",  # multi-line inspect output
    ],
)
def test_h1_pull_verify_fails_closed_on_mismatched_digest_or_malformed_id(
    tmp_path: Path,
    inspect_output: str,
) -> None:
    """NR-H7-H1: Mismatched digest or malformed/extra {{.Id}} output fails closed."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    calls_log = tmp_path / "calls.log"
    image_lock = tmp_path / "netrecon-image.lock"
    output_file = tmp_path / "inspect-out.txt"
    output_file.write_text(f"{inspect_output}\n")

    image_ref = f"{REPO}@sha256:{'a' * 64}"
    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            case "$1" in
                pull)
                    exit 0
                    ;;
                image)
                    cat -- "{output_file}"
                    ;;
                *)
                    exit 2
                    ;;
            esac"""
        ),
    )

    adapted = _make_testable_pull_script(tmp_path, mock_bin, image_lock)
    result = subprocess.run(
        [str(adapted), image_ref],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "Image digest or ID verification failed" in result.stderr
    assert result.stdout == ""


@pytest.mark.parametrize(
    "bad_ref",
    [
        f"{REPO}:latest",
        f"docker.io/library/alpine@sha256:{'a' * 64}",
        f"{REPO}@sha256:{'A' * 64}",
        f"{REPO}@sha256:{'a' * 63}",
    ],
)
def test_h1_pull_verify_rejects_non_ghcr_or_invalid_refs(
    tmp_path: Path,
    bad_ref: str,
) -> None:
    """NR-H7-H1: Strict GHCR digest-pinned regex rejects tags, other repos, and bad digests."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    calls_log = tmp_path / "calls.log"
    image_lock = tmp_path / "netrecon-image.lock"
    _write_stub_tool(mock_bin, "podman", calls_log, "exit 99")

    adapted = _make_testable_pull_script(tmp_path, mock_bin, image_lock)
    result = subprocess.run(
        [str(adapted), bad_ref],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode != 0
    assert "Invalid image reference" in result.stderr
    assert not calls_log.exists()


# ---------------------------------------------------------------------------
# NR-H7-L2: Expanded environment scrubbing across all three helper scripts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("script", ALL_SCRIPTS)
def test_l2_all_helper_scripts_unset_expanded_env_vars(script: Path) -> None:
    """NR-H7-L2: All 3 helper scripts unset the full expanded container/runtime env list."""
    text = script.read_text()
    unset_lines = re.findall(r"(?m)^unset (.+)$", text)
    assert unset_lines, f"No unset statement found in {script.name}"
    unset_vars: set[str] = set()
    for line in unset_lines:
        unset_vars.update(line.split())
    missing = EXPANDED_UNSET_VARS - unset_vars
    assert not missing, f"{script.name} missing unset vars: {sorted(missing)}"

    export_line = re.search(r"(?m)^export (.+)$", text)
    assert export_line is not None
    exported = export_line.group(1)
    assert 'HOME="/root"' in exported
    assert 'PATH="/usr/sbin:/usr/bin:/sbin:/bin"' in exported
    assert 'LC_ALL="C"' in exported
    assert "IFS=$' \\t\\n'" in exported


def test_l2_pull_verify_scrubs_poisoned_container_env_vars_at_runtime(tmp_path: Path) -> None:
    """NR-H7-L2: Poisoned container/storage/remote env vars are absent when podman executes."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    calls_log = tmp_path / "calls.log"
    env_dump = tmp_path / "podman-env.txt"
    image_lock = tmp_path / "netrecon-image.lock"

    digest_hex = "c" * 64
    image_id_hex = "d" * 64
    image_ref = f"{REPO}@sha256:{digest_hex}"

    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            case "$1" in
                pull)
                    env > "{env_dump}"
                    exit 0
                    ;;
                image)
                    printf 'sha256:%s %s\\n' "{digest_hex}" "{image_id_hex}"
                    ;;
                *)
                    exit 2
                    ;;
            esac"""
        ),
    )

    adapted = _make_testable_pull_script(tmp_path, mock_bin, image_lock)
    poisoned_env = os.environ.copy()
    for var in EXPANDED_UNSET_VARS:
        poisoned_env[var] = f"/poisoned/{var}"

    result = subprocess.run(
        [str(adapted), image_ref],
        capture_output=True,
        text=True,
        env=poisoned_env,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    seen_vars = {
        line.split("=", 1)[0]
        for line in env_dump.read_text().splitlines()
        if "=" in line
    }
    leaked = EXPANDED_UNSET_VARS & seen_vars
    assert not leaked, f"Leaked poisoned env vars into podman: {sorted(leaked)}"


# ---------------------------------------------------------------------------
# NR-H7-L3: Explicit INT, TERM, HUP signal traps & deterministic cleanup
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("script", [OFFLINE_SCRIPT, SECRET_SCRIPT])
def test_l3_signal_traps_present_for_int_term_hup_and_exit(script: Path) -> None:
    """NR-H7-L3: offline-load and secret-provision trap EXIT, INT, TERM, and HUP."""
    text = script.read_text()
    assert "on_signal()" in text
    assert "trap cleanup EXIT" in text
    assert "trap 'on_signal 2' INT" in text
    assert "trap 'on_signal 15' TERM" in text
    assert "trap 'on_signal 1' HUP" in text
    assert "trap - INT TERM HUP" in text
    assert "exit $((128 + sig))" in text


def test_l3_secret_provision_deletes_temp_file_on_sigterm(tmp_path: Path) -> None:
    """NR-H7-L3: SIGTERM during netrecon-secret-provision.sh deletes the 0600 temp secret file."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    secret_tmp_dir = tmp_path / "secret-tmp"
    secret_tmp_dir.mkdir(mode=0o700)
    calls_log = tmp_path / "calls.log"
    ready_file = tmp_path / "podman-ready"
    unblock_file = tmp_path / "podman-unblock"

    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            printf 'ready\\n' > "{ready_file}"
            for _ in $(seq 1 100); do
                if [[ -f "{unblock_file}" ]]; then
                    printf -- '--replace\\n'
                    exit 0
                fi
                sleep 0.05
            done
            exit 0"""
        ),
    )

    adapted = _make_testable_secret_script(tmp_path, mock_bin, secret_tmp_dir)
    proc = subprocess.Popen(
        [str(adapted)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None
    proc.stdin.write("Abcdef0123456789!@#$%^&*ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    proc.stdin.close()
    proc.stdin = None

    try:
        _wait_for_path(ready_file, timeout_s=5.0)
        temp_files = list(secret_tmp_dir.glob("netrecon-secret.*"))
        assert len(temp_files) == 1
        assert stat.S_IMODE(temp_files[0].stat().st_mode) == 0o600

        proc.send_signal(signal.SIGTERM)
        unblock_file.write_text("go\n")
        stdout, stderr = proc.communicate(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    assert proc.returncode == 128 + signal.SIGTERM, stderr
    assert stdout == ""
    assert list(secret_tmp_dir.glob("netrecon-secret.*")) == []
    # Secret provisioning must not continue after SIGTERM.
    calls = calls_log.read_text().splitlines()
    assert len(calls) == 1
    assert calls[0] == "podman secret create --help"


def test_l3_offline_load_deletes_archive_on_sigterm(tmp_path: Path) -> None:
    """NR-H7-L3: SIGTERM during netrecon-offline-load.sh deletes the staged archive."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    image_lock = tmp_path / "netrecon-image.lock"
    calls_log = tmp_path / "calls.log"
    ready_file = tmp_path / "skopeo-ready"
    unblock_file = tmp_path / "skopeo-unblock"

    payload = b"cycle8-sigterm-archive"
    staged = tmp_path / "staged.ociarchive"
    staged.write_bytes(payload)
    archive_sha = hashlib.sha256(payload).hexdigest()

    manifest_bytes = b'{"schemaVersion":2,"test":"sigterm"}'
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()

    _write_stub_tool(
        mock_bin,
        "skopeo",
        calls_log,
        textwrap.dedent(
            f"""\
            printf 'ready\\n' > "{ready_file}"
            for _ in $(seq 1 100); do
                if [[ -f "{unblock_file}" ]]; then
                    cat -- "{manifest_file}"
                    exit 0
                fi
                sleep 0.05
            done
            exit 0"""
        ),
    )
    _write_stub_tool(mock_bin, "podman", calls_log, "exit 99")

    adapted = _make_testable_offline_script(tmp_path, mock_bin, offline_dir, image_lock)
    proc = subprocess.Popen(
        [str(adapted), str(staged), archive_sha, expected_digest, "e" * 64],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_for_path(ready_file, timeout_s=5.0)
        assert (offline_dir / "netrecon-mcp.ociarchive").exists()

        proc.send_signal(signal.SIGTERM)
        unblock_file.write_text("go\n")
        stdout, stderr = proc.communicate(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    assert proc.returncode == 128 + signal.SIGTERM, stderr
    assert stdout == ""
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()
    assert not list(offline_dir.glob(".netrecon-mcp.*"))


def test_l3_offline_load_tracks_loaded_unverified_for_signal_cleanup() -> None:
    """NR-H7-L3 / CWE-459: offline-load tracks loaded_unverified for signal/abnormal cleanup."""
    text = OFFLINE_SCRIPT.read_text()

    assert "loaded_unverified=0\ncleanup() {" in text
    assert (
        '    if [[ "${loaded_unverified:-0}" == 1 ]]; then\n'
        "        cleanup_newly_loaded_images || true\n"
        "    fi\n"
        '    if [[ -n "$tmp" ]]; then rm -f -- "$tmp" || failed=1; fi\n'
        '    if [[ -n "$manifest_file" ]]; then rm -f -- "$manifest_file" || failed=1; fi\n'
        '    if [[ -n "$archive" ]]; then rm -f -- "$archive" || failed=1; fi'
    ) in text
    assert (
        "loaded_unverified=1\n"
        'if ! load_output="$(podman load --signature-policy '
        '/etc/containers/policy.json -i "$archive")"; then'
    ) in text
    assert (
        'write_pin_marker "$expected_digest" "$expected_id"\n'
        "printf 'Verified manifest digest: sha256:%s\\nVerified image ID: sha256:%s\\n'"
    ) in text
    assert "    if ! cleanup_newly_loaded_images; then\n" in text


@pytest.mark.parametrize("sigterm_stage", ["load", "inspect"])
def test_l3_offline_load_cleans_unverified_images_on_sigterm(
    tmp_path: Path,
    sigterm_stage: str,
) -> None:
    """NR-H7-L3 / CWE-459: SIGTERM during/after podman load removes unverified images."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    image_lock = tmp_path / "netrecon-image.lock"
    calls_log = tmp_path / "calls.log"
    ready_file = tmp_path / "podman-ready"
    unblock_file = tmp_path / "podman-unblock"
    store_file = tmp_path / "image-store.txt"

    preexisting_id = "1" * 64
    unverified_id = "2" * 64
    store_file.write_text(f"{preexisting_id}\n")

    payload = b"cycle8-sigterm-unverified-image-archive"
    staged = tmp_path / "staged.ociarchive"
    staged.write_bytes(payload)
    archive_sha = hashlib.sha256(payload).hexdigest()

    manifest_bytes = ('{"schemaVersion":2,"config":{"digest":"sha256:' + "2" * 64 + '"}}').encode()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()

    _write_stub_tool(
        mock_bin,
        "skopeo",
        calls_log,
        f'cat -- "{manifest_file}"\n',
    )
    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            case "$1" in
                images)
                    cat -- "{store_file}"
                    ;;
                load)
                    printf '%s\\n' "{unverified_id}" >> "{store_file}"
                    if [[ "{sigterm_stage}" == "load" ]]; then
                        printf 'ready\\n' > "{ready_file}"
                        for _ in $(seq 1 100); do
                            if [[ -f "{unblock_file}" ]]; then
                                break
                            fi
                            sleep 0.05
                        done
                    fi
                    printf 'Loaded image: {REPO}:unverified\\n'
                    ;;
                image)
                    if [[ "{sigterm_stage}" == "inspect" ]]; then
                        printf 'ready\\n' > "{ready_file}"
                        for _ in $(seq 1 100); do
                            if [[ -f "{unblock_file}" ]]; then
                                printf 'sha256:%s\\n' "{unverified_id}"
                                exit 0
                            fi
                            sleep 0.05
                        done
                        exit 0
                    fi
                    exit 99
                    ;;
                rmi)
                    grep -vxF -- "$4" "{store_file}" > "{store_file}.tmp" || true
                    mv -f -- "{store_file}.tmp" "{store_file}"
                    ;;
                *)
                    exit 2
                    ;;
            esac"""
        ),
    )

    adapted = _make_testable_offline_script(tmp_path, mock_bin, offline_dir, image_lock)
    proc = subprocess.Popen(
        [str(adapted), str(staged), archive_sha, expected_digest, unverified_id],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_for_path(ready_file, timeout_s=5.0)
        assert (offline_dir / "netrecon-mcp.ociarchive").exists()
        assert unverified_id in store_file.read_text().splitlines()

        proc.send_signal(signal.SIGTERM)
        unblock_file.write_text("go\n")
        stdout, stderr = proc.communicate(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    assert proc.returncode == 128 + signal.SIGTERM, stderr
    assert stdout == ""
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()
    assert not list(offline_dir.glob(".netrecon-mcp.*"))
    assert store_file.read_text().splitlines() == [preexisting_id]

    calls = calls_log.read_text().splitlines()
    assert f"podman rmi --force -- {unverified_id}" in calls
    assert f"podman rmi --force -- {preexisting_id}" not in calls
    if sigterm_stage == "load":
        assert not any(line.startswith("podman image inspect ") for line in calls)
    else:
        assert any(line.startswith("podman image inspect ") for line in calls)
        assert not any(f"{REPO}@sha256:{expected_digest}" in line for line in calls)


def test_l3_offline_load_sigterm_removes_archive_even_if_image_cleanup_fails(
    tmp_path: Path,
) -> None:
    """NR-H7-L3 / CWE-459: cleanup() tolerates image cleanup errors so archive is still removed."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    image_lock = tmp_path / "netrecon-image.lock"
    calls_log = tmp_path / "calls.log"
    ready_file = tmp_path / "podman-ready"
    unblock_file = tmp_path / "podman-unblock"
    store_file = tmp_path / "image-store.txt"

    preexisting_id = "1" * 64
    unverified_id = "2" * 64
    store_file.write_text(f"{preexisting_id}\n")

    payload = b"cycle8-sigterm-cleanup-fail-archive"
    staged = tmp_path / "staged.ociarchive"
    staged.write_bytes(payload)
    archive_sha = hashlib.sha256(payload).hexdigest()

    manifest_bytes = ('{"schemaVersion":2,"config":{"digest":"sha256:' + "2" * 64 + '"}}').encode()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()

    _write_stub_tool(
        mock_bin,
        "skopeo",
        calls_log,
        f'cat -- "{manifest_file}"\n',
    )
    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            case "$1" in
                images)
                    cat -- "{store_file}"
                    ;;
                load)
                    printf '%s\\n' "{unverified_id}" >> "{store_file}"
                    printf 'ready\\n' > "{ready_file}"
                    for _ in $(seq 1 100); do
                        if [[ -f "{unblock_file}" ]]; then
                            break
                        fi
                        sleep 0.05
                    done
                    printf 'Loaded image: {REPO}:unverified\\n'
                    ;;
                rmi)
                    exit 1
                    ;;
                *)
                    exit 2
                    ;;
            esac"""
        ),
    )

    adapted = _make_testable_offline_script(tmp_path, mock_bin, offline_dir, image_lock)
    proc = subprocess.Popen(
        [str(adapted), str(staged), archive_sha, expected_digest, unverified_id],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_for_path(ready_file, timeout_s=5.0)
        assert (offline_dir / "netrecon-mcp.ociarchive").exists()

        proc.send_signal(signal.SIGTERM)
        unblock_file.write_text("go\n")
        stdout, stderr = proc.communicate(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    assert proc.returncode == 128 + signal.SIGTERM, stderr
    assert stdout == ""
    assert f"Image cleanup failed for {unverified_id}" in stderr
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()
    assert not list(offline_dir.glob(".netrecon-mcp.*"))
    calls = calls_log.read_text().splitlines()
    assert f"podman rmi --force -- {unverified_id}" in calls


def test_l3_offline_load_preserves_verified_image_after_verification_succeeds(
    tmp_path: Path,
) -> None:
    """NR-H7-L3 / CWE-459: Clearing loaded_unverified after verification preserves the image."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    image_lock = tmp_path / "netrecon-image.lock"
    calls_log = tmp_path / "calls.log"
    store_file = tmp_path / "image-store.txt"

    preexisting_id = "1" * 64
    expected_id = "3" * 64
    store_file.write_text(f"{preexisting_id}\n")

    payload = b"cycle8-verified-image-archive"
    staged = tmp_path / "staged.ociarchive"
    staged.write_bytes(payload)
    archive_sha = hashlib.sha256(payload).hexdigest()

    manifest_bytes = ('{"schemaVersion":2,"config":{"digest":"sha256:' + "3" * 64 + '"}}').encode()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()

    _write_stub_tool(
        mock_bin,
        "skopeo",
        calls_log,
        f'cat -- "{manifest_file}"\n',
    )
    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            case "$1" in
                images)
                    cat -- "{store_file}"
                    ;;
                load)
                    printf '%s\\n' "{expected_id}" >> "{store_file}"
                    printf 'Loaded image: {REPO}:v1\\n'
                    ;;
                image)
                    printf 'sha256:%s\\n' "{expected_id}"
                    ;;
                rmi)
                    exit 99
                    ;;
                *)
                    exit 2
                    ;;
            esac"""
        ),
    )

    adapted = _make_testable_offline_script(tmp_path, mock_bin, offline_dir, image_lock)
    result = subprocess.run(
        [str(adapted), str(staged), archive_sha, expected_digest, expected_id],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == (
        f"Verified manifest digest: sha256:{expected_digest}\n"
        f"Verified image ID: sha256:{expected_id}\n"
    )
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()
    assert store_file.read_text().splitlines() == [preexisting_id, expected_id]
    calls = calls_log.read_text().splitlines()
    assert not any(line.startswith("podman rmi ") for line in calls)


# ---------------------------------------------------------------------------
# NR-H7-L4: Shared /run/lock/netrecon-image.lock serialization
# ---------------------------------------------------------------------------


def test_l4_shared_image_lock_contract_in_pull_and_offline() -> None:
    """NR-H7-L4: pull-verify and offline-load validate and flock /run/lock/netrecon-image.lock."""
    pull_text = PULL_SCRIPT.read_text()
    offline_text = OFFLINE_SCRIPT.read_text()

    required_snippets = (
        "image_lockfile=/run/lock/netrecon-image.lock",
        'check_ancestors "$image_lockfile"',
        '[[ ! -L "$image_lockfile" ]] || fail "Untrusted image store lockfile"',
        'exec 8<>"$image_lockfile"',
        'flock -w 30 8 || fail "Timed out waiting for image store lock"',
    )
    for text in (pull_text, offline_text):
        for snippet in required_snippets:
            assert snippet in text

    assert (
        pull_text.index('check_ancestors "$image_lockfile"')
        < pull_text.index('exec 8<>"$image_lockfile"')
        < pull_text.index('flock -w 30 8 || fail "Timed out waiting for image store lock"')
        < pull_text.index("podman pull ")
    )
    assert (
        offline_text.index('flock -n 9 || fail "Offline load lock is already held"')
        < offline_text.index('check_ancestors "$image_lockfile"')
        < offline_text.index('exec 8<>"$image_lockfile"')
        < offline_text.index('flock -w 30 8 || fail "Timed out waiting for image store lock"')
        < offline_text.index("declare -A preexisting_ids=()")
        < offline_text.index("podman load ")
    )


def test_l4_pull_verify_image_lock_contention_and_symlink_rejection(tmp_path: Path) -> None:
    """NR-H7-L4: Held image store lock causes bounded-wait timeout; symlink fails closed."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    calls_log = tmp_path / "calls.log"
    image_lock = tmp_path / "netrecon-image.lock"
    _write_stub_tool(mock_bin, "podman", calls_log, "exit 99")

    adapted = _make_testable_pull_script(tmp_path, mock_bin, image_lock, lock_wait=1)
    image_ref = f"{REPO}@sha256:{'a' * 64}"

    image_lock.touch(mode=0o600)
    with image_lock.open("w") as lock_handle:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            result = subprocess.run(
                [str(adapted), image_ref],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert result.returncode != 0
            assert "Timed out waiting for image store lock" in result.stderr
            assert not calls_log.exists()
        finally:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)

    image_lock.unlink()
    image_lock.symlink_to(tmp_path / "symlink-target")
    sym_result = subprocess.run(
        [str(adapted), image_ref],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert sym_result.returncode != 0
    assert "Untrusted image store lockfile" in sym_result.stderr
    assert not calls_log.exists()


def test_l4_offline_load_image_lock_contention_and_symlink_rejection(tmp_path: Path) -> None:
    """NR-H7-L4: Held shared image lock blocks offline-load before podman and cleans archive."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    image_lock = tmp_path / "netrecon-image.lock"
    calls_log = tmp_path / "calls.log"

    payload = b"cycle8-lock-contention-archive"
    staged = tmp_path / "staged.ociarchive"
    staged.write_bytes(payload)
    archive_sha = hashlib.sha256(payload).hexdigest()

    manifest_bytes = ('{"schemaVersion":2,"config":{"digest":"sha256:' + "f" * 64 + '"}}').encode()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()

    _write_stub_tool(
        mock_bin,
        "skopeo",
        calls_log,
        f'cat -- "{manifest_file}"\n',
    )
    _write_stub_tool(mock_bin, "podman", calls_log, "exit 99")

    adapted = _make_testable_offline_script(
        tmp_path, mock_bin, offline_dir, image_lock, lock_wait=1
    )
    image_lock.touch(mode=0o600)
    with image_lock.open("w") as lock_handle:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            result = subprocess.run(
                [str(adapted), str(staged), archive_sha, expected_digest, "f" * 64],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert result.returncode != 0
            assert "Timed out waiting for image store lock" in result.stderr
            calls = calls_log.read_text().splitlines()
            assert not any(line.startswith("podman ") for line in calls)
            assert not (offline_dir / "netrecon-mcp.ociarchive").exists()
        finally:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)

    image_lock.unlink()
    image_lock.symlink_to(tmp_path / "symlink-target")
    sym_result = subprocess.run(
        [str(adapted), str(staged), archive_sha, expected_digest, "f" * 64],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert sym_result.returncode != 0
    assert "Untrusted image store lockfile" in sym_result.stderr
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()


# ---------------------------------------------------------------------------
# Byte-identical FCOS Butane sync and bash syntax checks
# ---------------------------------------------------------------------------


def test_butane_all_three_helper_scripts_are_byte_identical_and_valid() -> None:
    """All three updated helper scripts pass bash -n and match deploy/fcos/netrecon-mcp.bu."""
    parsed = _parse_butane()
    files = {entry["path"]: entry for entry in parsed["storage"]["files"]}

    for script in ALL_SCRIPTS:
        syntax = subprocess.run(
            ["bash", "-n", str(script)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert syntax.returncode == 0, f"{script.name}: {syntax.stderr}"

        target_path = f"/usr/local/libexec/netrecon/{script.name}"
        entry = files.get(target_path)
        assert entry is not None, f"Missing Butane entry: {target_path}"
        assert entry["mode"] == 0o755
        assert entry["overwrite"] is True
        assert entry["user"]["name"] == "root"
        assert entry["group"]["name"] == "root"
        assert entry["contents"]["inline"].encode("utf-8") == script.read_bytes()
