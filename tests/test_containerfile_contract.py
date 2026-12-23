"""Static hardening contract assertions for Containerfile and .containerignore (V-27)."""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTAINERFILE = REPO_ROOT / "Containerfile"
CONTAINERIGNORE = REPO_ROOT / ".containerignore"

EXPECTED_BASE_IMAGE = (
    "registry.fedoraproject.org/fedora:44"
    "@sha256:b41ade077b5e1c683a42508e6a5735a85a07f22fd9840fa5738df83a2e77acba"
)


def _read_containerfile() -> str:
    assert CONTAINERFILE.is_file(), "Containerfile must exist at repository root"
    return CONTAINERFILE.read_text(encoding="utf-8")


def test_base_image_is_pinned_fedora_44_digest() -> None:
    content = _read_containerfile()
    from_lines = [
        line.strip()
        for line in content.splitlines()
        if line.strip().upper().startswith("FROM ")
    ]
    assert len(from_lines) == 1
    assert from_lines[0] == f"FROM {EXPECTED_BASE_IMAGE}"


def test_oci_labels_present() -> None:
    content = _read_containerfile()
    for label_key in (
        'org.opencontainers.image.title="netrecon-mcp"',
        'org.opencontainers.image.version="0.1.0"',
        "org.opencontainers.image.description=",
        "org.opencontainers.image.base.digest=",
    ):
        assert label_key in content


def test_dnf_install_hardened_and_minimal_packages() -> None:
    content = _read_containerfile()
    assert "--setopt=install_weak_deps=False" in content
    assert "--setopt=gpgcheck=1" in content
    assert "dnf clean all" in content
    assert "/var/cache/dnf" in content

    for pkg in ("iputils", "nmap", "bind-utils", "whois", "python3", "python3-mcp"):
        assert re.search(rf"\b{re.escape(pkg)}\b", content), f"Missing package: {pkg}"

    for forbidden_pkg in ("jwhois", "python3-pip", "gcc", "g++", "clang", "make"):
        assert not re.search(rf"\b{re.escape(forbidden_pkg)}\b", content), (
            f"Forbidden package referenced: {forbidden_pkg}"
        )


def test_non_root_user_and_readonly_permissions() -> None:
    content = _read_containerfile()
    assert "10001" in content
    assert "/sbin/nologin" in content

    user_lines = [
        line.strip()
        for line in content.splitlines()
        if line.strip().upper().startswith("USER ")
    ]
    assert user_lines, "Containerfile must define a USER directive"
    assert user_lines[-1] == "USER 10001:10001"

    assert "0555" in content
    assert "0444" in content
    assert "WORKDIR /app" in content
    assert "EXPOSE 8080" in content


def test_hardened_env_and_exec_form_entrypoint() -> None:
    content = _read_containerfile()
    for env_pair in (
        "PYTHONPATH=/app/src",
        "PYTHONDONTWRITEBYTECODE=1",
        "PYTHONUNBUFFERED=1",
        "MCP_TRANSPORT=streamable-http",
        "MCP_BIND_HOST=0.0.0.0",
        "MCP_BIND_PORT=8080",
    ):
        assert env_pair in content

    entrypoint_lines = [
        line.strip()
        for line in content.splitlines()
        if line.strip().upper().startswith("ENTRYPOINT ")
    ]
    assert len(entrypoint_lines) == 1
    raw_json = entrypoint_lines[0][len("ENTRYPOINT ") :].strip()
    parsed = json.loads(raw_json)
    assert parsed == ["/usr/bin/python3", "-m", "netrecon_mcp"]


def test_no_pypi_compilers_dangerous_tools_or_hardcoded_secrets() -> None:
    content = _read_containerfile()
    forbidden_patterns = [
        r"\bpip\s+install\b",
        r"\bpip3\s+install\b",
        r"\buv\s+pip\b",
        r"\bcurl\b",
        r"\bwget\b",
        r"\bchmod\s+777\b",
        r"\bsetcap\b",
        r"MCP_TOKEN\s*=",
        r"BEARER_TOKEN\s*=",
        r"API_KEY\s*=",
        r"SECRET_KEY\s*=",
    ]
    for pattern in forbidden_patterns:
        assert not re.search(pattern, content, flags=re.IGNORECASE), (
            f"Forbidden pattern matched in Containerfile: {pattern}"
        )


def test_containerignore_excludes_non_runtime_files() -> None:
    assert CONTAINERIGNORE.is_file(), ".containerignore must exist at repository root"
    entries = {
        line.strip()
        for line in CONTAINERIGNORE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required in (".git", "tests", "*.pyc", ".pytest_cache", ".ruff_cache", "README.md"):
        assert required in entries
    assert any("__pycache__" in entry for entry in entries)
