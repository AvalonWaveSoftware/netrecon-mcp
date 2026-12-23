"""Cycle 6 remediation tests for helper scripts, Quadlet ordering, and FCOS Butane."""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import shutil
import stat
import subprocess
import textwrap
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
QUADLET_BRIDGED = ROOT / "deploy/netrecon-mcp.container"
QUADLET_HOST = ROOT / "deploy/netrecon-mcp-host.container"
BUTANE = ROOT / "deploy/fcos/netrecon-mcp.bu"
REPO = "ghcr.io/avalonwavesoftware/netrecon-mcp"

REQUIRED_UNSET_VARS = {
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "CONTAINERS_POLICY_JSON",
    "CONTAINERS_CONF",
    "CONTAINERS_CONF_OVERRIDE",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "REGISTRY_AUTH_FILE",
}


def _parse_butane() -> dict[str, Any]:
    text = BUTANE.read_text()
    if yaml is not None:
        parsed = yaml.safe_load(text)
        assert isinstance(parsed, dict)
        return parsed

    def _parse_storage_section(kind: str) -> list[dict[str, Any]]:
        match = re.search(rf"(?ms)^  {kind}:\n(.*?)(?=^  [a-z]+:|\Z)", text)
        assert match
        entries: list[dict[str, Any]] = []
        for block in re.split(r"(?m)^    - path: ", match.group(1))[1:]:
            path, _, rest = block.partition("\n")
            mode_match = re.search(r"(?m)^      mode: ([0-7]+)$", rest)
            user_match = re.search(r"(?m)^      user:\n        name: (\S+)$", rest)
            group_match = re.search(r"(?m)^      group:\n        name: (\S+)$", rest)
            if path.strip() in {"/etc/subuid", "/etc/subgid"}:
                entries.append({"path": path.strip()})
                continue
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
        return entries

    return {
        "storage": {
            "directories": _parse_storage_section("directories"),
            "files": _parse_storage_section("files"),
        }
    }


def _make_testable_offline_script(
    tmp_path: Path,
    mock_bin: Path,
    offline_dir: Path,
) -> Path:
    """Adapt netrecon-offline-load.sh for unprivileged execution in tmp_path."""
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
            '[[ "$(id -u)" == 0 ]] || fail "Root is required"',
            ": # root check bypassed for unprivileged test harness",
        ),
        (
            'check_ancestors "$archive"',
            ": # ancestor check bypassed under /tmp",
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
            "image_lockfile=/run/lock/netrecon-image.lock",
            f'image_lockfile="{tmp_path / "netrecon-image.lock"}"',
        ),
        (
            'check_ancestors "$image_lockfile"',
            ": # image lock ancestor check bypassed under /tmp",
        ),
    ]
    for old, new in replacements:
        assert old in script_text, f"Expected snippet missing from script: {old}"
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


def _write_stub_podman(mock_bin: Path, log_file: Path, body: str) -> Path:
    stub = mock_bin / "podman"
    stub.write_text(
        "#!/usr/bin/bash\n"
        "set -euo pipefail\n"
        f'printf "%s\\n" "$*" >> "{log_file}"\n'
        f"{body}\n"
    )
    stub.chmod(0o755)
    return stub


def _write_stub_skopeo(
    mock_bin: Path,
    manifest_file: Path,
    log_file: Path | None = None,
) -> Path:
    stub = mock_bin / "skopeo"
    log_line = f'printf "%s\\n" "$*" >> "{log_file}"\n' if log_file is not None else ""
    stub.write_text(
        "#!/usr/bin/bash\n"
        "set -euo pipefail\n"
        f"{log_line}"
        'if [[ "$1" == "inspect" && "$2" == "--raw" && "$3" == "--policy" ]]; then\n'
        f'    cat -- "{manifest_file}"\n'
        "    exit 0\n"
        "fi\n"
        "exit 2\n"
    )
    stub.chmod(0o755)
    return stub


def _create_staged_archive(
    tmp_path: Path,
    payload: bytes = b"oci-archive-bytes",
) -> tuple[Path, str]:
    staged = tmp_path / "staged.ociarchive"
    staged.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    return staged, digest


@pytest.mark.parametrize("script", ALL_SCRIPTS)
def test_m3_helper_scripts_sanitize_environment_and_signature_policy(script: Path) -> None:
    """NR-F5-M3: All helper scripts sanitize env vars, HOME, PATH, LC_ALL, IFS."""
    text = script.read_text()
    assert stat.S_IMODE(script.stat().st_mode) == 0o755
    syntax = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    assert syntax.returncode == 0, syntax.stderr

    unset_lines = re.findall(r"(?m)^unset (.+)$", text)
    unset_vars: set[str] = set()
    for line in unset_lines:
        unset_vars.update(line.split())
    assert REQUIRED_UNSET_VARS <= unset_vars

    export_line = re.search(r"(?m)^export (.+)$", text)
    assert export_line is not None
    exported = export_line.group(1)
    assert 'HOME="/root"' in exported
    assert 'PATH="/usr/sbin:/usr/bin:/sbin:/bin"' in exported
    assert 'LC_ALL="C"' in exported
    assert "IFS=$' \\t\\n'" in exported
    assert not re.search(r"\bpodman\b[^\n]*--policy\b", text)


def test_m3_podman_signature_policy_flags() -> None:
    """NR-F5-M3: podman pull and podman load pass --signature-policy explicitly."""
    pull_text = PULL_SCRIPT.read_text()
    offline_text = OFFLINE_SCRIPT.read_text()

    assert 'podman pull --signature-policy /etc/containers/policy.json -- "$IMAGE_REF"' in pull_text
    assert "--policy /etc/containers/policy.json" not in pull_text
    assert (
        'podman load --signature-policy /etc/containers/policy.json -i "$archive"' in offline_text
    )
    assert not re.search(r"\bpodman\b[^\n]*--policy\b", offline_text)
    assert (
        'skopeo inspect --raw --policy /etc/containers/policy.json "oci-archive:$archive"'
        in offline_text
    )


def test_h4_offline_load_validates_four_args_and_manifest_resolution() -> None:
    """NR-F5-H4: netrecon-offline-load.sh requires 4 strictly validated args and digest check."""
    text = OFFLINE_SCRIPT.read_text()
    assert '[[ "$#" == 4 ]]' in text
    assert f'target_ref="{REPO}@sha256:${{expected_digest}}"' in text

    valid_hash = "a" * 64
    valid_digest = "b" * 64
    valid_id = "c" * 64
    cases = [
        (["/missing", valid_hash, valid_id], "Usage:"),
        (["/missing", valid_hash, valid_digest, valid_id, "extra"], "Usage:"),
        (["/missing", "A" * 64, valid_digest, valid_id], "Invalid hash, manifest digest"),
        (["/missing", "$(id)", valid_digest, valid_id], "Invalid hash, manifest digest"),
        (["/missing", valid_hash, "sha256:bad", valid_id], "Invalid hash, manifest digest"),
        (["/missing", valid_hash, valid_digest, "z" * 64], "Invalid hash, manifest digest"),
    ]
    command = 'id() { printf "0\\n"; }; export -f id; exec bash "$@"'
    for args, expected_err in cases:
        result = subprocess.run(
            ["bash", "-c", command, "bash", str(OFFLINE_SCRIPT), *args],
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert result.returncode != 0
        assert expected_err in result.stderr


def test_m2_offline_load_cleans_up_on_image_id_mismatch(tmp_path: Path) -> None:
    """NR-F5-M2: Image ID mismatch removes loaded image via podman rmi and deletes archive."""
    text = OFFLINE_SCRIPT.read_text()
    assert "podman rmi --force --" in text
    assert "cleanup_newly_loaded_images" in text

    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    log_file = tmp_path / "podman.log"

    manifest_bytes = ('{"schemaVersion":2,"config":{"digest":"sha256:' + "2" * 64 + '"}}').encode()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()
    expected_id = "2" * 64
    wrong_id = "9" * 64
    staged, archive_sha = _create_staged_archive(tmp_path)

    _write_stub_skopeo(mock_bin, manifest_file)
    _write_stub_podman(
        mock_bin,
        log_file,
        textwrap.dedent(
            f"""\
            case "$1" in
                images)
                    exit 0
                    ;;
                load)
                    printf 'Loaded image: sha256:{wrong_id}\\n'
                    ;;
                image)
                    printf 'sha256:{wrong_id}\\n'
                    ;;
                rmi)
                    exit 0
                    ;;
                *)
                    exit 2
                    ;;
            esac"""
        ),
    )

    adapted = _make_testable_offline_script(tmp_path, mock_bin, offline_dir)
    result = subprocess.run(
        [str(adapted), str(staged), archive_sha, expected_digest, expected_id],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "Loaded image ID mismatch" in result.stderr
    log_lines = log_file.read_text().splitlines()
    assert any(
        line.startswith("load --signature-policy /etc/containers/policy.json -i ")
        for line in log_lines
    )
    assert f"rmi --force -- {expected_id}" in log_lines
    assert f"rmi --force -- {wrong_id}" not in log_lines
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()
    assert not list(offline_dir.glob(".netrecon-mcp.*"))


@pytest.mark.parametrize(
    ("manifest_behavior", "expected_error"),
    [
        ("exit 1", "Pinned GHCR manifest digest does not resolve locally"),
        (
            "printf 'sha256:" + "f" * 64 + "\\n'",
            "Pinned GHCR manifest digest resolved to unexpected",
        ),
    ],
)
def test_m2_offline_load_cleans_up_on_manifest_digest_mismatch(
    tmp_path: Path,
    manifest_behavior: str,
    expected_error: str,
) -> None:
    """NR-F5-M2 + H4: Manifest digest failure removes loaded images and deletes archive."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    log_file = tmp_path / "podman.log"

    manifest_bytes = ('{"schemaVersion":2,"config":{"digest":"sha256:' + "4" * 64 + '"}}').encode()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()
    expected_id = "4" * 64
    target_ref = f"{REPO}@sha256:{expected_digest}"
    staged, archive_sha = _create_staged_archive(tmp_path)

    _write_stub_skopeo(mock_bin, manifest_file)
    _write_stub_podman(
        mock_bin,
        log_file,
        textwrap.dedent(
            f"""\
            case "$1" in
                images)
                    exit 0
                    ;;
                load)
                    printf 'Loaded image: sha256:{expected_id}\\n'
                    ;;
                image)
                    ref="${{@: -1}}"
                    if [[ "$ref" == "{target_ref}" ]]; then
                        {manifest_behavior}
                    fi
                    printf 'sha256:{expected_id}\\n'
                    ;;
                rmi)
                    exit 0
                    ;;
                *)
                    exit 2
                    ;;
            esac"""
        ),
    )

    adapted = _make_testable_offline_script(tmp_path, mock_bin, offline_dir)
    result = subprocess.run(
        [
            str(adapted),
            str(staged),
            archive_sha,
            f"sha256:{expected_digest}",
            f"sha256:{expected_id}",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert expected_error in result.stderr
    log_lines = log_file.read_text().splitlines()
    assert f"rmi --force -- {expected_id}" in log_lines
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()


def test_h4_offline_load_succeeds_when_digest_and_image_id_match(tmp_path: Path) -> None:
    """NR-F5-H4: Happy path verifies manifest digest and image ID and cleans up archive."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    log_file = tmp_path / "podman.log"

    manifest_bytes = ('{"schemaVersion":2,"config":{"digest":"sha256:' + "6" * 64 + '"}}').encode()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()
    expected_id = "6" * 64
    target_ref = f"{REPO}@sha256:{expected_digest}"
    staged, archive_sha = _create_staged_archive(tmp_path)

    _write_stub_skopeo(mock_bin, manifest_file)
    _write_stub_podman(
        mock_bin,
        log_file,
        textwrap.dedent(
            f"""\
            case "$1" in
                images)
                    exit 0
                    ;;
                load)
                    printf 'Loaded image: {target_ref}\\n'
                    ;;
                image)
                    printf 'sha256:{expected_id}\\n'
                    ;;
                *)
                    exit 2
                    ;;
            esac"""
        ),
    )

    adapted = _make_testable_offline_script(tmp_path, mock_bin, offline_dir)
    result = subprocess.run(
        [str(adapted), str(staged), archive_sha, f"sha256:{expected_digest}", expected_id],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert f"Verified manifest digest: sha256:{expected_digest}" in result.stdout
    assert f"Verified image ID: sha256:{expected_id}" in result.stdout
    log_lines = log_file.read_text().splitlines()
    assert not any(line.startswith("rmi ") for line in log_lines)
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()


def test_m4_offline_load_flock_contract_and_concurrency(tmp_path: Path) -> None:
    """NR-F5-M4: Exclusive non-blocking flock runs before staging/cleanup and fails closed."""
    text = OFFLINE_SCRIPT.read_text()
    lock_decl = 'lockfile="$offline_dir/.netrecon-offline-load.lock"'
    symlink_check = '[[ ! -L "$lockfile" ]] || fail "Untrusted lockfile"'
    fd_open = 'exec 9>"$lockfile"'
    flock_call = 'flock -n 9 || fail "Offline load lock is already held"'

    for snippet in (lock_decl, symlink_check, fd_open, flock_call):
        assert snippet in text
    assert text.index(symlink_check) < text.index(fd_open) < text.index(flock_call)
    assert text.index(flock_call) < text.index("trap cleanup EXIT")
    assert text.index(flock_call) < text.index("mktemp")
    assert text.index(flock_call) < text.index("podman load")

    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    log_file = tmp_path / "podman.log"
    _write_stub_podman(mock_bin, log_file, "exit 99")

    staged, archive_sha = _create_staged_archive(tmp_path)
    adapted = _make_testable_offline_script(tmp_path, mock_bin, offline_dir)
    lock_path = offline_dir / ".netrecon-offline-load.lock"
    inflight_archive = offline_dir / "netrecon-mcp.ociarchive"
    inflight_archive.write_bytes(b"active-peer-archive")

    with lock_path.open("w") as lock_handle:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            result = subprocess.run(
                [str(adapted), str(staged), archive_sha, "a" * 64, "b" * 64],
                capture_output=True,
                text=True,
                timeout=5,
            )
            assert result.returncode != 0
            assert "Offline load lock is already held" in result.stderr
            assert inflight_archive.exists()
            assert not log_file.exists()

            if shutil.which("flock"):
                direct = subprocess.run(
                    ["flock", "-n", str(lock_path), "true"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                assert direct.returncode != 0
        finally:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)

    # Symlink at lockfile path must also fail closed.
    lock_path.unlink()
    lock_path.symlink_to(tmp_path / "symlink-target")
    sym_result = subprocess.run(
        [str(adapted), str(staged), archive_sha, "a" * 64, "b" * 64],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert sym_result.returncode != 0
    assert "Untrusted lockfile" in sym_result.stderr


def test_h3_quadlets_and_butane_cycle_free_ordering() -> None:
    """NR-F5-H3: Mutual Conflicts= plus cycle-free After=/Before= in Quadlets and Butane."""
    bridged_text = QUADLET_BRIDGED.read_text()
    host_text = QUADLET_HOST.read_text()

    assert "Conflicts=netrecon-mcp-host.service\nAfter=netrecon-mcp-host.service\n" in bridged_text
    assert "Before=netrecon-mcp-host.service" not in bridged_text
    assert "Conflicts=netrecon-mcp.service\nBefore=netrecon-mcp.service\n" in host_text
    assert "After=netrecon-mcp.service" not in host_text

    parsed = _parse_butane()
    files = {entry["path"]: entry for entry in parsed["storage"]["files"]}
    inline_unit = files["/etc/containers/systemd/netrecon-mcp.container"]["contents"]["inline"]
    assert inline_unit == bridged_text
    assert "Conflicts=netrecon-mcp-host.service\nAfter=netrecon-mcp-host.service\n" in inline_unit


def test_h3_quadlet_dryrun_and_systemd_analyze_verify(tmp_path: Path) -> None:
    """NR-F5-H3: Generated systemd units pass systemd-analyze verify with no ordering cycle."""
    quadlet_bin = Path("/usr/libexec/podman/quadlet")
    systemd_analyze = shutil.which("systemd-analyze")
    if not quadlet_bin.exists() or systemd_analyze is None:
        pytest.skip("quadlet or systemd-analyze not available in test environment")

    input_dir = tmp_path / "quadlets"
    input_dir.mkdir()
    for unit in (QUADLET_BRIDGED, QUADLET_HOST):
        (input_dir / unit.name).write_text(unit.read_text().replace("<IMAGE_DIGEST>", "a" * 64))

    env = os.environ.copy()
    env["QUADLET_UNIT_DIRS"] = str(input_dir)
    dryrun = subprocess.run(
        [str(quadlet_bin), "-dryrun"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )
    assert dryrun.returncode == 0, dryrun.stderr

    generated: dict[str, str] = {}
    current_name: str | None = None
    current_lines: list[str] = []
    for line in dryrun.stdout.splitlines(keepends=True):
        header = re.fullmatch(r"---([^/\s]+?\.service)---\r?\n?", line)
        if header:
            if current_name is not None:
                generated[current_name] = "".join(current_lines)
            current_name = header.group(1)
            current_lines = []
        elif current_name is not None:
            current_lines.append(line)
    if current_name is not None:
        generated[current_name] = "".join(current_lines)

    assert "netrecon-mcp.service" in generated
    assert "netrecon-mcp-host.service" in generated
    assert "Conflicts=netrecon-mcp-host.service" in generated["netrecon-mcp.service"]
    assert "After=netrecon-mcp-host.service" in generated["netrecon-mcp.service"]
    assert "Conflicts=netrecon-mcp.service" in generated["netrecon-mcp-host.service"]
    assert "Before=netrecon-mcp.service" in generated["netrecon-mcp-host.service"]

    out_dir = tmp_path / "generated"
    out_dir.mkdir()
    bridged_service = out_dir / "netrecon-mcp.service"
    host_service = out_dir / "netrecon-mcp-host.service"
    bridged_service.write_text(generated["netrecon-mcp.service"])
    host_service.write_text(generated["netrecon-mcp-host.service"])

    verify = subprocess.run(
        [systemd_analyze, "verify", str(bridged_service), str(host_service)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    combined = f"{verify.stdout}\n{verify.stderr}"
    assert verify.returncode == 0, combined
    assert "ordering cycle" not in combined.lower()


def test_l3_butane_installs_helper_scripts_byte_identically() -> None:
    """NR-F5-L3: Butane installs all 3 root helper scripts under /usr/local/libexec/netrecon/."""
    parsed = _parse_butane()
    directories = {entry["path"]: entry for entry in parsed["storage"]["directories"]}
    files = {entry["path"]: entry for entry in parsed["storage"]["files"]}

    libexec_dir = directories.get("/usr/local/libexec/netrecon")
    assert libexec_dir is not None
    assert libexec_dir["mode"] == 0o755
    assert libexec_dir["user"]["name"] == "root"
    assert libexec_dir["group"]["name"] == "root"

    for script in ALL_SCRIPTS:
        target_path = f"/usr/local/libexec/netrecon/{script.name}"
        entry = files.get(target_path)
        assert entry is not None, f"Missing Butane file entry: {target_path}"
        assert entry["mode"] == 0o755
        assert entry["overwrite"] is True
        assert entry["user"]["name"] == "root"
        assert entry["group"]["name"] == "root"
        assert entry["contents"]["inline"] == script.read_text()


def test_butane_cosign_placeholder_comment_is_neutral() -> None:
    """Butane cosign.pub omits approval notes and matches deploy/cosign.pub."""
    text = BUTANE.read_text()
    assert "pending Master Chief approval" not in text

    parsed = _parse_butane()
    files = {entry["path"]: entry for entry in parsed["storage"]["files"]}
    cosign_inline = files["/etc/containers/keys/netrecon-mcp-cosign.pub"]["contents"]["inline"]
    assert cosign_inline == (ROOT / "deploy/cosign.pub").read_text()
