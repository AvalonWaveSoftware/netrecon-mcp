"""Cycle 9 Chunk 3 contract tests for README OAuth/FCOS deployment, cryptography dep, and rc1."""

from __future__ import annotations

import re
import shlex
import tomllib
from pathlib import Path

import pytest

from netrecon_mcp.schemas import ERROR_CODES

REPO_ROOT = Path(__file__).resolve().parent.parent
README_FILE = REPO_ROOT / "README.md"
CONTAINERFILE = REPO_ROOT / "Containerfile"
PYPROJECT_FILE = REPO_ROOT / "pyproject.toml"
NOTICE_FILE = REPO_ROOT / "NOTICE"

EXPECTED_PYPROJECT_VERSION = "0.2.1"
EXPECTED_OCI_VERSION = "0.2.1"


def _strip_comments(text: str) -> str:
    """Return text without full-line '#' comments."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _join_line_continuations(text: str) -> str:
    """Join shell/Containerfile backslash-newline continuations."""
    return re.sub(r"\\\r?\n", " ", text)


def _extract_streamable_http_podman_run(readme_text: str) -> str:
    """Extract the Streamable HTTP `podman run` bash snippet from README.md."""
    section_match = re.search(
        r"^###\s+2\.\s+Streamable HTTP Transport\b.*?(?=^###\s+|\Z)",
        readme_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert section_match is not None, (
        "README.md missing '### 2. Streamable HTTP Transport' section"
    )
    section = section_match.group(0)

    bash_blocks = re.findall(r"```bash\r?\n(.*?)\r?\n```", section, flags=re.DOTALL)
    podman_run_blocks = [block for block in bash_blocks if "podman run" in block]
    assert len(podman_run_blocks) == 1, (
        f"Expected exactly one Streamable HTTP podman run block, found {len(podman_run_blocks)}"
    )
    return podman_run_blocks[0]


def _parse_podman_run_env(tokens: list[str]) -> dict[str, str]:
    env_map: dict[str, str] = {}
    idx = 2
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in {"-e", "--env"}:
            assert idx + 1 < len(tokens), f"Dangling {tok} flag without value"
            env_spec = tokens[idx + 1]
            idx += 2
        elif tok.startswith("--env="):
            env_spec = tok.removeprefix("--env=")
            idx += 1
        elif tok.startswith("-e") and len(tok) > 2:
            env_spec = tok[2:]
            idx += 1
        else:
            idx += 1
            continue

        key, sep, val = env_spec.partition("=")
        assert sep == "=", f"Malformed env assignment {env_spec!r}"
        assert key not in env_map, f"Duplicate env assignment {key!r}"
        env_map[key] = val
    return env_map


def _extract_dnf_install_packages(containerfile_text: str) -> list[str]:
    """Return positional RPM package names passed to `dnf install` in Containerfile."""
    active = _join_line_continuations(_strip_comments(containerfile_text))
    match = re.search(r"\bdnf\s+install\b([^;&|\n]+)", active)
    assert match is not None, "Containerfile must contain a 'dnf install' command"
    tokens = shlex.split(match.group(1))
    return [tok for tok in tokens if not tok.startswith("-")]


def _extract_oci_image_version(containerfile_text: str) -> str:
    """Extract the active `org.opencontainers.image.version` LABEL value from Containerfile."""
    active = _strip_comments(containerfile_text)
    matches = re.findall(r'org\.opencontainers\.image\.version="([^"]+)"', active)
    assert len(matches) == 1, (
        f"Expected exactly one org.opencontainers.image.version label, found {matches!r}"
    )
    return matches[0]


def _oci_semver_to_pep440(oci_version: str) -> str:
    """Map release SemVer (e.g. '0.1.0-rc.1') to PEP 440 (e.g. '0.1.0rc1')."""
    rc_match = re.fullmatch(r"(\d+\.\d+\.\d+)-rc\.(\d+)", oci_version)
    if rc_match:
        return f"{rc_match.group(1)}rc{rc_match.group(2)}"
    if re.fullmatch(r"\d+\.\d+\.\d+", oci_version):
        return oci_version
    raise AssertionError(f"Unsupported OCI version format: {oci_version!r}")


# ---------------------------------------------------------------------------
# README.md Streamable HTTP podman run hardening, OAuth-only config, FCOS & NPSL
# ---------------------------------------------------------------------------


def test_readme_streamable_http_podman_run_uses_oauth_and_hardening() -> None:
    """README Streamable HTTP podman run enforces plain-Podman hardening and OAuth 2.0 env."""
    assert README_FILE.is_file(), "README.md must exist at repository root"
    readme_text = README_FILE.read_text(encoding="utf-8")
    podman_cmd = _extract_streamable_http_podman_run(readme_text)
    tokens = shlex.split(_join_line_continuations(podman_cmd))
    assert tokens[:2] == ["podman", "run"]

    for required_flag in (
        "--init",
        "--read-only",
        "--read-only-tmpfs=false",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--cap-add=NET_RAW",
        "--pids-limit=256",
        "--memory=512m",
        "--memory-swap=512m",
        "--cpus=2",
    ):
        assert required_flag in tokens, f"Missing hardening flag {required_flag!r}"

    assert "--tmpfs" in tokens
    assert "/tmp:rw,noexec,nosuid,nodev,size=16m" in tokens
    assert "--user" in tokens
    assert "10001:10001" in tokens
    assert "-p" in tokens
    assert "127.0.0.1:8080:8080" in tokens
    assert not any(tok == "--secret" or tok.startswith("--secret=") for tok in tokens)

    env_map = _parse_podman_run_env(tokens)
    assert env_map.get("MCP_TRANSPORT") == "streamable-http"
    for oauth_var in (
        "MCP_OAUTH_ISSUERS",
        "MCP_OAUTH_AUDIENCES",
        "MCP_OAUTH_REQUIRED_SCOPES",
        "MCP_PUBLIC_ORIGIN",
        "MCP_OAUTH_ALLOWED_TENANT_IDS",
    ):
        assert oauth_var in env_map, f"Missing OAuth env var {oauth_var!r} in README podman run"

    assert "netrecon_token" not in readme_text
    assert "netrecon_mcp_bearer_token" not in readme_text


def test_readme_fcos_signed_only_pull_policy_and_npsl_notice() -> None:
    """README documents FCOS signed-only pull policy, Cosign verification, and verbatim NPSL."""
    readme_text = README_FILE.read_text(encoding="utf-8")
    for required in (
        "deploy/fcos/policy.json",
        "deploy/fcos/registries.d/netrecon-mcp.yaml",
        "deploy/cosign.pub",
        "/etc/containers/policy.json",
        "/etc/containers/registries.d/netrecon-mcp.yaml",
        "/etc/pki/containers/netrecon-mcp-cosign.pub",
        "cosign verify --key deploy/cosign.pub",
    ):
        assert required in readme_text, f"README missing FCOS/Cosign reference: {required!r}"
    assert NOTICE_FILE.read_text(encoding="utf-8").strip() in readme_text


# ---------------------------------------------------------------------------
# QA-I-L3: Explicit cryptography dependency in Containerfile and pyproject.toml
# ---------------------------------------------------------------------------


def test_containerfile_explicitly_installs_python3_cryptography() -> None:
    """QA-I-L3: Containerfile explicitly installs python3-cryptography via dnf install."""
    assert CONTAINERFILE.is_file(), "Containerfile must exist at repository root"
    content = CONTAINERFILE.read_text(encoding="utf-8")
    packages = _extract_dnf_install_packages(content)

    for name in ("python3-mcp", "python3-cryptography"):
        matches = [
            pkg for pkg in packages if pkg == name or re.match(rf"^{re.escape(name)}-[0-9]+:", pkg)
        ]
        assert len(matches) == 1, f"Containerfile dnf install must include {name} exactly once"


def test_dnf_install_extractor_ignores_comments_and_catches_missing_pkg() -> None:
    """QA-I-L3 negative self-test: commented-out python3-cryptography is not accepted."""
    fake_containerfile = (
        "# python3-cryptography\n"
        "RUN dnf install -y --setopt=install_weak_deps=False --setopt=gpgcheck=1 \\\n"
        "    python3 \\\n"
        "    python3-mcp \\\n"
        "  && dnf clean all\n"
    )
    packages = _extract_dnf_install_packages(fake_containerfile)
    assert "python3-mcp" in packages
    assert "python3-cryptography" not in packages


def test_pyproject_declares_cryptography_and_preserves_mcp_cap() -> None:
    """QA-I-L3: pyproject.toml declares cryptography>=42.0 and preserves mcp>=1.26.0,<2."""
    assert PYPROJECT_FILE.is_file(), "pyproject.toml must exist at repository root"
    data = tomllib.loads(PYPROJECT_FILE.read_text(encoding="utf-8"))
    deps = data["project"]["dependencies"]

    assert isinstance(deps, list)
    assert "cryptography>=42.0" in deps, (
        "QA-I-L3: pyproject.toml [project].dependencies must include "
        f"cryptography>=42.0: {deps!r}"
    )
    assert "mcp>=1.26.0,<2" in deps, (
        f"Standing rule: pyproject.toml must preserve mcp>=1.26.0,<2: {deps!r}"
    )
    assert "uvicorn>=0.30" in deps, (
        f"pyproject.toml must preserve uvicorn>=0.30: {deps!r}"
    )
    assert set(deps) == {
        "mcp>=1.26.0,<2", "uvicorn>=0.30", "cryptography>=42.0",
        "PyJWT[crypto]>=2.8,<3", "httpx>=0.27",
    }, (
        f"Unexpected runtime dependencies in pyproject.toml: {deps!r}"
    )


# ---------------------------------------------------------------------------
# Steering Item #1: Version consistency for v0.1.0-rc.1
# ---------------------------------------------------------------------------


def test_version_consistency_for_v0_1_0_rc1() -> None:
    """Steering Item #1: pyproject.toml and OCI image version are 0.2.1."""
    pyproject = tomllib.loads(PYPROJECT_FILE.read_text(encoding="utf-8"))
    pyproject_version = pyproject["project"]["version"]
    assert pyproject_version == EXPECTED_PYPROJECT_VERSION, (
        f"Expected pyproject.toml version {EXPECTED_PYPROJECT_VERSION!r}, "
        f"got {pyproject_version!r}"
    )

    oci_version = _extract_oci_image_version(CONTAINERFILE.read_text(encoding="utf-8"))
    assert oci_version == EXPECTED_OCI_VERSION, (
        f"Expected Containerfile org.opencontainers.image.version={EXPECTED_OCI_VERSION!r}, "
        f"got {oci_version!r}"
    )

    assert _oci_semver_to_pep440(oci_version) == pyproject_version, (
        f"OCI version {oci_version!r} does not map to PEP 440 version {pyproject_version!r}"
    )


@pytest.mark.parametrize(
    ("oci_version", "pyproject_version"),
    [
        ("0.1.0", "0.1.0rc1"),
        ("0.1.0-rc.1", "0.1.0"),
        ("0.1.0-rc.2", "0.1.0rc1"),
    ],
)
def test_version_mapping_detects_drift(oci_version: str, pyproject_version: str) -> None:
    """Negative self-test: SemVer-to-PEP-440 mapping catches version mismatches."""
    assert _oci_semver_to_pep440(oci_version) != pyproject_version


def test_direct_oauth_dependencies_are_declared() -> None:
    project = tomllib.loads(PYPROJECT_FILE.read_text())["project"]
    assert "PyJWT[crypto]>=2.8,<3" in project["dependencies"]
    assert "httpx>=0.27" in project["dependencies"]
    container = CONTAINERFILE.read_text()
    assert "python3-jwt+crypto" in container
    assert "python3-httpx" in container


def test_nr_l_l3_readme_rpm_list_and_error_codes() -> None:
    """NR-L-L3 / QA-K-M4 / NR-K-L3 / T-M-DOC-02 / SR-DOC-01 / V-DOC: Verify README RPM list and schema error codes."""
    readme_text = README_FILE.read_text(encoding="utf-8")
    lines = readme_text.splitlines()
    for rpm in (
        "python3-mcp",
        "python3-cryptography",
        "python3-jwt+crypto",
        "python3-httpx",
        "iputils",
        "nmap",
        "bind-utils",
        "whois",
    ):
        assert f"`{rpm}`" in lines[2], f"README line 3 missing RPM `{rpm}`"

    error_line = next(
        line for line in lines if "Every tool returns a common structured object" in line
    )
    for code in ERROR_CODES:
        assert f"`{code}`" in error_line, f"README error-code line missing `{code}`"
    assert "collapse DNS resolution failures to `TARGET_DENIED` (`NR-K-L7`)" in error_line

    assert "netrecon_token" not in readme_text
    assert "netrecon_mcp_bearer_token" not in readme_text
