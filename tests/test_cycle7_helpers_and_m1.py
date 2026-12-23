"""Cycle 7 remediation tests for G6-M2, G6-H2, G6-M3, and G6-M1."""

from __future__ import annotations

import ast
import hashlib
import os
import re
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
BUTANE = ROOT / "deploy/fcos/netrecon-mcp.bu"
COSIGN_PUB = ROOT / "deploy/cosign.pub"
REPO = "ghcr.io/avalonwavesoftware/netrecon-mcp"

PLACEHOLDER_MARKERS = (
    "test placeholder",
    "placeholder test public key",
    "placeholder-test-public-key",
    "replace-with-approved-custodian",
)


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
        item: dict[str, Any] = {"path": path.strip()}
        if "        inline: |\n" in rest:
            inline = rest.split("        inline: |\n", 1)[1]
            item["contents"] = {"inline": textwrap.dedent(inline)}
        entries.append(item)
    return {"storage": {"files": entries}}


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


def _create_staged_archive(
    tmp_path: Path,
    payload: bytes = b"cycle7-oci-archive-bytes",
) -> tuple[Path, str]:
    staged = tmp_path / "staged.ociarchive"
    staged.write_bytes(payload)
    return staged, hashlib.sha256(payload).hexdigest()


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


def _write_stub_skopeo_manifest(
    mock_bin: Path,
    log_file: Path,
    manifest_file: Path,
    *,
    exit_code: int = 0,
) -> Path:
    if exit_code != 0:
        body = f"exit {exit_code}"
    else:
        body = textwrap.dedent(
            f"""\
            if [[ "$1" == "inspect" && "$2" == "--raw" && "$3" == "--policy" ]]; then
                cat -- "{manifest_file}"
                exit 0
            fi
            exit 2"""
        )
    return _write_stub_tool(mock_bin, "skopeo", log_file, body)


@pytest.mark.parametrize("script", ALL_SCRIPTS)
def test_g6_m2_helper_scripts_shebang_header_and_butane_sync(script: Path) -> None:
    """G6-M2: All 3 scripts use #!/usr/bin/bash -p, document clean-env root use, and match .bu."""
    text = script.read_text()
    lines = text.splitlines()
    assert lines[0] == "#!/usr/bin/bash -p"

    header_comments = []
    for line in lines[1:]:
        if line.startswith("#"):
            header_comments.append(line)
        else:
            break
    header_block = "\n".join(header_comments)
    assert "root" in header_block.lower()
    assert "clean environment" in header_block.lower()
    assert "env -i" in header_block
    assert f"/usr/local/libexec/netrecon/{script.name}" in header_block

    assert "set -euo pipefail" in text
    assert "umask 077" in text
    assert (
        'export HOME="/root" PATH="/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL="C" IFS=$\' \\t\\n\''
        in text
    )

    syntax = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=5)
    assert syntax.returncode == 0, syntax.stderr

    parsed = _parse_butane()
    files = {entry["path"]: entry for entry in parsed["storage"]["files"]}
    inline = files[f"/usr/local/libexec/netrecon/{script.name}"]["contents"]["inline"]
    assert inline == text


@pytest.mark.parametrize("script", ALL_SCRIPTS)
def test_g6_m2_privileged_shebang_blocks_bash_env_and_exported_funcs(
    tmp_path: Path,
    script: Path,
) -> None:
    """G6-M2: #!/usr/bin/bash -p ignores BASH_ENV and exported shell functions before line 1."""
    marker = tmp_path / "bash-env-executed"
    evil_env = tmp_path / "evil-bash-env.sh"
    evil_env.write_text(f'printf "pwned\\n" > "{marker}"\n')

    env = os.environ.copy()
    env["BASH_ENV"] = str(evil_env)
    result = subprocess.run(
        [str(script), "--invalid-flag"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        timeout=5,
    )
    assert result.returncode != 0
    assert not marker.exists()

    if os.geteuid() != 0:
        spoof = subprocess.run(
            [
                "bash",
                "-c",
                'id() { printf "0\\n"; }; export -f id; "$1" --invalid-flag',
                "_",
                str(script),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert spoof.returncode != 0
        assert "Root is required" in spoof.stderr


@pytest.mark.parametrize("id_format", ["bare", "prefixed"])
def test_g6_h2_offline_load_accepts_bare_and_prefixed_image_ids(
    tmp_path: Path,
    id_format: str,
) -> None:
    """G6-H2: Both bare-hex (podman 5.8.9) and sha256:-prefixed Image IDs succeed."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    calls_log = tmp_path / "calls.log"

    manifest_bytes = ('{"schemaVersion":2,"config":{"digest":"sha256:' + "a" * 64 + '"}}').encode()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()
    expected_id = "a" * 64
    preexisting_id = "b" * 64
    reported_id = expected_id if id_format == "bare" else f"sha256:{expected_id}"
    reported_preexisting = (
        preexisting_id if id_format == "bare" else f"sha256:{preexisting_id}"
    )
    target_ref = f"{REPO}@sha256:{expected_digest}"
    staged, archive_sha = _create_staged_archive(tmp_path)

    _write_stub_skopeo_manifest(mock_bin, calls_log, manifest_file)
    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            case "$1" in
                images)
                    printf '{reported_preexisting}\\n'
                    ;;
                load)
                    printf 'Loaded image: {target_ref}\\n'
                    ;;
                image)
                    printf '{reported_id}\\n'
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
    assert result.returncode == 0, result.stderr
    assert f"Verified manifest digest: sha256:{expected_digest}" in result.stdout
    assert f"Verified image ID: sha256:{expected_id}" in result.stdout

    calls = calls_log.read_text().splitlines()
    skopeo_idx = next(
        i for i, line in enumerate(calls) if line.startswith("skopeo inspect --raw --policy ")
    )
    load_idx = next(i for i, line in enumerate(calls) if line.startswith("podman load "))
    assert skopeo_idx < load_idx
    assert not any(line.startswith("podman rmi ") for line in calls)
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()


def test_g6_h2_preseeded_stale_local_digest_fails_on_archive_manifest_mismatch(
    tmp_path: Path,
) -> None:
    """G6-H2: Pre-seeded local digest mapping cannot satisfy mismatched staged archive manifest."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    calls_log = tmp_path / "calls.log"

    expected_manifest = b'{"schemaVersion":2,"image":"trusted-release"}'
    actual_archive_manifest = b'{"schemaVersion":2,"image":"tampered-archive"}'
    manifest_file = tmp_path / "actual-manifest.json"
    manifest_file.write_bytes(actual_archive_manifest)

    expected_digest = hashlib.sha256(expected_manifest).hexdigest()
    expected_id = "c" * 64
    staged, archive_sha = _create_staged_archive(tmp_path)

    _write_stub_skopeo_manifest(mock_bin, calls_log, manifest_file)
    # Even though local Podman storage already maps the pinned GHCR digest to expected_id,
    # direct skopeo inspection of the staged archive MUST reject before podman load runs.
    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            case "$1" in
                images)
                    printf '{expected_id}\\n'
                    ;;
                load)
                    printf 'Loaded image: {REPO}@sha256:{expected_digest}\\n'
                    ;;
                image)
                    printf '{expected_id}\\n'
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
    assert "Archive manifest digest mismatch" in result.stderr

    calls = calls_log.read_text().splitlines()
    assert any(line.startswith("skopeo inspect --raw --policy ") for line in calls)
    assert not any(line.startswith("podman load ") for line in calls)
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()


def test_g6_h2_skopeo_inspect_failure_fails_closed_before_podman_load(tmp_path: Path) -> None:
    """G6-H2: Non-zero skopeo inspect fails closed before podman load and cleans up archive."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    calls_log = tmp_path / "calls.log"
    manifest_file = tmp_path / "unused-manifest.json"
    manifest_file.write_bytes(b"{}")

    staged, archive_sha = _create_staged_archive(tmp_path)
    _write_stub_skopeo_manifest(mock_bin, calls_log, manifest_file, exit_code=1)
    _write_stub_tool(mock_bin, "podman", calls_log, "exit 99")

    adapted = _make_testable_offline_script(tmp_path, mock_bin, offline_dir)
    result = subprocess.run(
        [str(adapted), str(staged), archive_sha, "d" * 64, "e" * 64],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "Archive manifest inspection failed" in result.stderr
    calls = calls_log.read_text().splitlines()
    assert any(line.startswith("skopeo inspect --raw --policy ") for line in calls)
    assert not any(line.startswith("podman ") for line in calls)
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()


def test_g6_m3_podman_rmi_has_no_or_true_and_cleanup_defined_before_load() -> None:
    """G6-M3: podman rmi never suppresses failures with || true and cleanup precedes load."""
    text = OFFLINE_SCRIPT.read_text()
    assert "cleanup_newly_loaded_images()" in text
    assert text.index("cleanup_newly_loaded_images()") < text.index("podman load ")

    rmi_lines = [line.strip() for line in text.splitlines() if "podman rmi" in line]
    assert rmi_lines, "Expected podman rmi invocation in netrecon-offline-load.sh"
    for line in rmi_lines:
        assert "|| true" not in line
        assert "2>/dev/null" not in line
        assert "2>&1" not in line


def test_g6_m3_preexisting_image_preserved_and_new_mismatched_image_removed(
    tmp_path: Path,
) -> None:
    """G6-M3: Pre-existing storage ID is never passed to rmi; newly loaded mismatch is removed."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    calls_log = tmp_path / "calls.log"
    state_file = tmp_path / "podman-images.txt"

    manifest_bytes = ('{"schemaVersion":2,"config":{"digest":"sha256:' + "1" * 64 + '"}}').encode()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()
    expected_id = "1" * 64
    preexisting_id = "2" * 64
    wrong_new_id = "9" * 64
    extra_new_id = "8" * 64
    state_file.write_text(f"sha256:{preexisting_id}\n")
    staged, archive_sha = _create_staged_archive(tmp_path)

    _write_stub_skopeo_manifest(mock_bin, calls_log, manifest_file)
    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            case "$1" in
                images)
                    cat -- "{state_file}"
                    ;;
                load)
                    printf '%s\\n' "{wrong_new_id}" "{extra_new_id}" >> "{state_file}"
                    printf 'Loaded image: {preexisting_id}\\n'
                    printf 'Loaded image: {wrong_new_id}\\n'
                    ;;
                image)
                    ref="${{@: -1}}"
                    printf '%s\\n' "$ref"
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

    calls = calls_log.read_text().splitlines()
    rmi_calls = [line for line in calls if line.startswith("podman rmi ")]
    assert rmi_calls == [f"podman rmi --force -- {expected_id}"]
    assert all(extra_new_id not in line and wrong_new_id not in line for line in rmi_calls)
    assert all(preexisting_id not in line for line in rmi_calls)
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()


def test_g6_m3_podman_load_failure_cleans_up_new_image_without_touching_preexisting(
    tmp_path: Path,
) -> None:
    """G6-M3: Failed podman load cleans up newly added image IDs and preserves pre-existing IDs."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    calls_log = tmp_path / "calls.log"
    state_file = tmp_path / "podman-images.txt"

    manifest_bytes = ('{"schemaVersion":2,"config":{"digest":"sha256:' + "3" * 64 + '"}}').encode()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()
    expected_id = "3" * 64
    preexisting_id = "4" * 64
    partial_new_id = "7" * 64
    state_file.write_text(f"{preexisting_id}\n")
    staged, archive_sha = _create_staged_archive(tmp_path)

    _write_stub_skopeo_manifest(mock_bin, calls_log, manifest_file)
    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            case "$1" in
                images)
                    cat -- "{state_file}"
                    ;;
                load)
                    printf '%s\\n' "{partial_new_id}" >> "{state_file}"
                    exit 1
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
    assert "Image load failed" in result.stderr

    calls = calls_log.read_text().splitlines()
    rmi_calls = [line for line in calls if line.startswith("podman rmi ")]
    assert rmi_calls == [f"podman rmi --force -- {expected_id}"]
    assert all(partial_new_id not in line for line in rmi_calls)
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()


def test_g6_m3_podman_rmi_failure_fails_loudly_on_stderr(tmp_path: Path) -> None:
    """G6-M3: Non-zero podman rmi during cleanup reports cleanup failure loudly on stderr."""
    mock_bin = tmp_path / "bin"
    mock_bin.mkdir()
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir(mode=0o700)
    calls_log = tmp_path / "calls.log"

    manifest_bytes = ('{"schemaVersion":2,"config":{"digest":"sha256:' + "5" * 64 + '"}}').encode()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_bytes(manifest_bytes)
    expected_digest = hashlib.sha256(manifest_bytes).hexdigest()
    expected_id = "5" * 64
    wrong_id = "e" * 64
    staged, archive_sha = _create_staged_archive(tmp_path)

    _write_stub_skopeo_manifest(mock_bin, calls_log, manifest_file)
    _write_stub_tool(
        mock_bin,
        "podman",
        calls_log,
        textwrap.dedent(
            f"""\
            case "$1" in
                images)
                    exit 0
                    ;;
                load)
                    printf 'Loaded image: {wrong_id}\\n'
                    ;;
                image)
                    printf '{wrong_id}\\n'
                    ;;
                rmi)
                    printf 'simulated rmi error\\n' >&2
                    exit 1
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
    assert f"Image cleanup failed for {expected_id}" in result.stderr
    assert "simulated rmi error" in result.stderr
    assert not (offline_dir / "netrecon-mcp.ociarchive").exists()


def _extract_string_values(node: ast.AST, string_bindings: dict[str, str]) -> list[str]:
    values: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            values.append(sub.value)
        elif isinstance(sub, ast.Name) and sub.id in string_bindings:
            values.append(string_bindings[sub.id])
    return values


def test_g6_m1_no_test_hard_asserts_cosign_placeholder_text() -> None:
    """G6-M1: No test in tests/ hard-asserts placeholder text in cosign.pub or Butane inline."""
    self_path = Path(__file__).resolve()
    tests_dir = ROOT / "tests"
    violations: list[str] = []

    for test_file in sorted(tests_dir.glob("*.py")):
        if test_file.resolve() == self_path:
            continue
        source = test_file.read_text()
        tree = ast.parse(source, filename=str(test_file))

        string_bindings: dict[str, str] = {}
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                string_bindings[node.targets[0].id] = node.value.value

        for node in ast.walk(tree):
            if not isinstance(node, ast.Assert):
                continue
            for cmp_node in ast.walk(node.test):
                if not isinstance(cmp_node, ast.Compare):
                    continue
                if not any(isinstance(op, (ast.In, ast.Eq)) for op in cmp_node.ops):
                    continue
                for val in _extract_string_values(cmp_node, string_bindings):
                    lowered = val.lower()
                    if any(marker in lowered for marker in PLACEHOLDER_MARKERS):
                        violations.append(f"{test_file.name}:{node.lineno}: {val!r}")

    assert not violations, f"Tests must not hard-assert cosign placeholder text: {violations}"

    parsed = _parse_butane()
    files = {entry["path"]: entry for entry in parsed["storage"]["files"]}
    cosign_inline = files["/etc/containers/keys/netrecon-mcp-cosign.pub"]["contents"]["inline"]
    assert cosign_inline == COSIGN_PUB.read_text()
    assert "pending Master Chief approval" not in BUTANE.read_text()
