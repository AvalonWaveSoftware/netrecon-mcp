"""System FCOS, release signing, and privileged helper contracts."""

import os
import re
import stat
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUTANE = ROOT / "deploy/fcos/netrecon-mcp.bu"
WORKFLOW = ROOT / ".github/workflows/release.yml"
SCRIPTS = [
    ROOT / "scripts/netrecon-pull-verify.sh",
    ROOT / "scripts/netrecon-offline-load.sh",
    ROOT / "scripts/netrecon-secret-provision.sh",
]
REPO = "ghcr.io/avalonwavesoftware/netrecon-mcp"


def _storage_entries(kind):
    text = BUTANE.read_text()
    body = re.search(rf"(?ms)^  {kind}:\n(.*?)(?=^  [a-z]+:|\Z)", text)
    assert body
    entries = re.split(r"(?m)^    - path: ", body[1])[1:]
    result = {}
    for entry in entries:
        path, _, content = entry.partition("\n")
        assert path not in result
        result[path] = content
    return result


def test_fcos_storage_ownership_modes_and_inline_files():
    dirs = {
        "/etc/containers/keys": "0755",
        "/etc/containers/registries.d": "0755",
        "/etc/containers/systemd": "0755",
        "/var/lib/netrecon-mcp": "0755",
        "/var/lib/netrecon-mcp/offline": "0700",
        "/usr/local/libexec/netrecon": "0755",
    }
    files = {
        "/etc/containers/policy.json": ("deploy/fcos/policy.json", "0644"),
        "/etc/containers/registries.d/netrecon-mcp.yaml": (
            "deploy/fcos/registries.d/netrecon-mcp.yaml",
            "0644",
        ),
        "/etc/containers/keys/netrecon-mcp-cosign.pub": ("deploy/cosign.pub", "0644"),
        "/etc/containers/systemd/netrecon-mcp.container": (
            "deploy/netrecon-mcp.container",
            "0644",
        ),
        "/usr/local/libexec/netrecon/netrecon-pull-verify.sh": (
            "scripts/netrecon-pull-verify.sh",
            "0755",
        ),
        "/usr/local/libexec/netrecon/netrecon-offline-load.sh": (
            "scripts/netrecon-offline-load.sh",
            "0755",
        ),
        "/usr/local/libexec/netrecon/netrecon-secret-provision.sh": (
            "scripts/netrecon-secret-provision.sh",
            "0755",
        ),
    }
    directories, file_entries = _storage_entries("directories"), _storage_entries("files")
    assert set(directories) == set(dirs)
    assert set(file_entries) == set(files) | {"/etc/subuid", "/etc/subgid"}
    for path in ("/etc/subuid", "/etc/subgid"):
        assert 'append:\n        - inline: "containers:1000000:65536\\n"' in file_entries[path]
    for path, entry in directories.items():
        assert re.search(rf"(?m)^      mode: {dirs[path]}$", entry)
        assert re.search(r"(?m)^      user:\n        name: root$", entry)
        assert re.search(r"(?m)^      group:\n        name: root$", entry)
    for path, (source, mode) in files.items():
        entry = file_entries[path]
        assert re.search(rf"(?m)^      mode: {mode}$", entry)
        assert re.search(r"(?m)^      user:\n        name: root$", entry)
        assert re.search(r"(?m)^      group:\n        name: root$", entry)
        assert re.search(r"(?m)^      overwrite: true$", entry)
        inline = entry.split("        inline: |\n", 1)[1]
        assert textwrap.dedent(inline) == (ROOT / source).read_text()
        if source == "deploy/cosign.pub":
            assert "-----BEGIN PUBLIC KEY-----" in inline
            assert "-----END PUBLIC KEY-----" in inline
    text = BUTANE.read_text()
    assert "/home/netrecon/.config" not in text
    assert "/var/lib/systemd/linger" not in text


def test_fcos_accounts():
    text = BUTANE.read_text().split("storage:", 1)[0]
    users = re.split(r"(?m)^    - name: ", text.split("  users:\n", 1)[1])[1:]
    accounts = dict(user.split("\n", 1) for user in users)
    netrecon = accounts["netrecon"]
    assert re.search(r"(?m)^      shell: /sbin/nologin$", netrecon)
    assert "ssh_authorized_keys" not in netrecon
    assert not re.search(r"\b(?:wheel|sudo)\b", netrecon)
    assert re.search(r"(?m)^      groups:\n        - wheel\n        - sudo$", accounts["admin"])
    assert re.search(r"(?m)^      ssh_authorized_keys:\n        - \S", accounts["admin"])


@pytest.mark.parametrize("path", [BUTANE, ROOT / "deploy/netrecon-mcp.container",
                                  ROOT / "deploy/netrecon-mcp-host.container"])
def test_selinux_enforcement_is_not_disabled(path):
    assert not re.search(r"label\s*=\s*disable|SecurityLabelDisable\s*=\s*true",
                         path.read_text(), re.IGNORECASE)


@pytest.mark.parametrize("path", [ROOT / "deploy/netrecon-mcp.container",
                                  ROOT / "deploy/netrecon-mcp-host.container"])
def test_system_quadlet_contract(path):
    text = path.read_text()
    sections = dict(re.findall(r"(?ms)^\[([^]]+)\]\n(.*?)(?=^\[|\Z)", text))
    assert re.findall(r"(?m)^DefaultDependencies=(.*)$", sections["Quadlet"]) == ["false"]
    assert not re.search(r"(?m)^DefaultDependencies=", sections["Unit"])
    for key, value in {"Pull": "never", "UserNS": "auto", "User": "10001",
                       "Group": "10001", "DropCapability": "ALL"}.items():
        assert re.findall(rf"(?m)^{key}=(.*)$", sections["Container"]) == [value]


def _workflow_steps():
    text = WORKFLOW.read_text()
    job = text.split("  push-sign-attest-verify:\n", 1)[1].split("  tag-and-release:\n", 1)[0]
    steps = re.split(r"(?m)^      - name: ", job)[1:]
    return text, job, dict(step.split("\n", 1) for step in steps)


def _run_body(step):
    match = re.search(r"(?ms)^        run: \|\n(.*?)(?=^        [a-z-]+:|\Z)", step)
    assert match
    return match[1]


def test_release_tag_environment_and_ancestry_guard():
    _, job, steps = _workflow_steps()
    assert re.search(r"(?m)^    environment: release$", job)
    assert re.search(r"(?m)^    if: startsWith\(github.ref, 'refs/tags/v'\)$", job)
    guard = steps["Guard release tag and main ancestry"]
    assert "GITHUB_REF_VAL: ${{ github.ref }}" in guard
    assert "GITHUB_SHA_VAL: ${{ github.sha }}" in guard
    run = _run_body(guard)
    assert "^refs/tags/v" in run
    assert 'git merge-base --is-ancestor "${GITHUB_SHA_VAL}" origin/main' in run
    assert "${{" not in run


def test_release_signing_secrets_are_confined_and_never_echoed():
    text, _, steps = _workflow_steps()
    signing = steps["Sign container image with Cosign release key"]
    run = _run_body(signing)
    for secret in ("COSIGN_PRIVATE_KEY", "COSIGN_PASSWORD"):
        assert text.count(secret) == signing.count(secret)
        assert re.search(rf"(?m)^          {secret}: \${{{{ secrets\.{secret} }}}}$", signing)
        assert not re.search(rf"(?m)^\s*(?:echo|printf)\b.*{secret}", run)
    assert "--key env://COSIGN_PRIVATE_KEY" in run
    assert not re.search(r"(?m)^\s*set\s+-[a-z]*x", run)


def test_release_dual_signing_and_verification():
    _, _, steps = _workflow_steps()
    keyless = steps["Sign container image keyless (Sigstore OIDC)"]
    assert "cosign sign --yes" in _run_body(keyless)
    assert "COSIGN_PRIVATE_KEY" not in keyless and "COSIGN_PASSWORD" not in keyless
    verify = _run_body(steps["Verify key-based and keyless Cosign signatures"])
    assert "cosign verify --key deploy/cosign.pub" in verify
    assert "--certificate-identity-regexp" in verify
    assert "--certificate-oidc-issuer" in verify
    assert "https://token.actions.githubusercontent.com" in verify
    key = (ROOT / "deploy/cosign.pub").read_text()
    assert "-----BEGIN PUBLIC KEY-----" in key
    assert "-----END PUBLIC KEY-----" in key
    assert not re.search(r"BEGIN [A-Z ]*PRIVATE KEY", key, re.IGNORECASE)


@pytest.mark.parametrize("script", SCRIPTS)
def test_shell_helpers_baseline_and_nonroot(script):
    text = script.read_text()
    assert stat.S_IMODE(script.stat().st_mode) == 0o755
    assert subprocess.run(["bash", "-n", str(script)], capture_output=True).returncode == 0
    assert re.search(r"(?m)^set -euo pipefail$", text)
    unset = re.findall(r"(?m)^unset (.*)$", text)
    assert any({"CONTAINERS_POLICY_JSON", "CONTAINERS_CONF", "XDG_CONFIG_HOME"} <= set(
        line.split()) for line in unset)
    assert not re.search(r"(?m)^\s*(?:set\s+-[a-z]*x|eval\b)", text)
    if os.geteuid() == 0:
        pytest.skip("Non-root execution requires a non-root test runner")
    result = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=5)
    assert result.returncode != 0
    assert "Root is required" in result.stderr


@pytest.mark.parametrize(("script", "args", "error"), [
    (SCRIPTS[0], [REPO + "@sha256:" + "a" * 64 + "; id"], "Invalid image reference"),
    (SCRIPTS[0], [REPO + "@sha256:$(whoami)"], "Invalid image reference"),
    (SCRIPTS[0], [REPO + ":latest"], "Invalid image reference"),
    (SCRIPTS[0], ["ghcr.io/other/netrecon-mcp@sha256:" + "a" * 64], "Invalid image reference"),
    (SCRIPTS[0], [REPO + "@sha256:" + "z" * 64], "Invalid image reference"),
    (
        SCRIPTS[1],
        ["/missing", "$(whoami)", "sha256:" + "a" * 64, "b" * 64],
        "Invalid hash, manifest digest, or image ID",
    ),
    (
        SCRIPTS[1],
        ["/missing", "a" * 64, "sha256:" + "z" * 64, "b" * 64],
        "Invalid hash, manifest digest, or image ID",
    ),
    (
        SCRIPTS[1],
        ["/missing", "a" * 64, "sha256:" + "c" * 64, "b" * 63 + "; id"],
        "Invalid hash, manifest digest, or image ID",
    ),
    (SCRIPTS[2], ["token; id"], "Usage:"),
])
def test_shell_helpers_reject_invalid_arguments_after_root_check(script, args, error):
    # Exported Bash function intercepts only id; invalid arguments fail before any privileged work.
    command = 'id() { printf "0\\n"; }; export -f id; exec bash "$@"'
    result = subprocess.run(["bash", "-c", command, "bash", str(script), *args],
                            capture_output=True, text=True, timeout=5)
    assert result.returncode != 0
    assert error in result.stderr
