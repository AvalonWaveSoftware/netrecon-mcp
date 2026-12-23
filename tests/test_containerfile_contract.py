"""Static hardening contract assertions for Containerfile, Quadlet, and .containerignore (V-27)."""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTAINERFILE = REPO_ROOT / "Containerfile"
CONTAINERIGNORE = REPO_ROOT / ".containerignore"
QUADLET_BRIDGED_FILE = REPO_ROOT / "deploy" / "netrecon-mcp.container"
QUADLET_FILE = REPO_ROOT / "deploy" / "netrecon-mcp-host.container"

EXPECTED_BASE_IMAGE = (
    "registry.fedoraproject.org/fedora:44"
    "@sha256:b41ade077b5e1c683a42508e6a5735a85a07f22fd9840fa5738df83a2e77acba"
)


EXPECTED_SPDX_LICENSES = (
    "MIT AND GPL-2.0-only AND GPL-2.0-or-later AND GPL-3.0-or-later "
    "AND LGPL-2.0-or-later AND LGPL-2.1-only AND LGPL-2.1-or-later "
    "AND LGPL-3.0-or-later AND BSD-2-Clause AND BSD-3-Clause "
    "AND BSD-4-Clause AND BSD-4-Clause-UC AND 0BSD AND ISC AND MPL-2.0 "
    "AND Apache-2.0 AND BSL-1.0 AND Python-2.0.1 AND PSF-2.0 AND Zlib "
    "AND CC0-1.0 AND CC-BY-4.0 AND OLDAP-2.8 AND Unicode-3.0 "
    "AND Unicode-DFS-2016 AND MIT-open-group AND blessing "
    "AND Vim AND LicenseRef-Nmap AND LicenseRef-Fedora-Public-Domain"
)


def _strip_comments(text: str) -> str:
    """Strip full-line '#' comments so assertions only match active Containerfile directives."""
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


def _read_containerfile() -> str:
    assert CONTAINERFILE.is_file(), "Containerfile must exist at repository root"
    return _strip_comments(CONTAINERFILE.read_text(encoding="utf-8"))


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
        f'org.opencontainers.image.licenses="{EXPECTED_SPDX_LICENSES}"',
        "org.opencontainers.image.base.digest=",
    ):
        assert label_key in content
    assert "see rpm-manifest.txt" not in content
    assert re.search(
        r"^COPY\s+.*rpm-manifest\.txt\s+/app/rpm-manifest\.txt\s*$",
        content,
        flags=re.MULTILINE,
    ), "Containerfile must copy rpm-manifest.txt into /app/rpm-manifest.txt"
    assert (REPO_ROOT / "rpm-manifest.txt").is_file(), "rpm-manifest.txt must exist at repo root"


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
        "MCP_BIND_HOST=127.0.0.1",
        "MCP_BIND_PORT=8080",
    ):
        assert env_pair in content
    assert "MCP_BIND_HOST=0.0.0.0" not in content

    entrypoint_lines = [
        line.strip()
        for line in content.splitlines()
        if line.strip().upper().startswith("ENTRYPOINT ")
    ]
    assert len(entrypoint_lines) == 1
    raw_json = entrypoint_lines[0][len("ENTRYPOINT ") :].strip()
    parsed = json.loads(raw_json)
    assert parsed == ["/usr/bin/python3", "-m", "netrecon_mcp"]


def test_containerfile_strips_suid_file_caps_and_dangerous_binaries() -> None:
    """NR-M8 / NR-P3-1: Image build strips SUID/SGID, walks root st_dev to clear file capabilities, removes nmap scripts, and keeps ncat/nc."""
    content = _read_containerfile()
    assert "-perm -4000" in content
    assert "-perm -2000" in content
    assert "chmod a-s" in content
    assert "st_dev" in content
    assert "removexattr" in content
    assert "security.capability" in content
    for expected_errno in ("ENODATA", "ENOENT", "ENOTSUP", "EOPNOTSUPP"):
        assert expected_errno in content
    assert "rm -rf /usr/share/nmap/scripts" in content
    assert "/usr/bin/ncat" not in content
    assert "/usr/bin/nc" not in content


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
    for required in (
        ".git",
        "tests",
        "deploy",
        "deploy/",
        "*.container",
        "*.pyc",
        ".pytest_cache",
        ".ruff_cache",
        "README.md",
    ):
        assert required in entries
    assert any("__pycache__" in entry for entry in entries)
    assert "rpm-manifest.txt" not in entries
    assert "*.txt" not in entries


def _parse_quadlet_sections(path: Path = QUADLET_FILE) -> dict[str, list[str]]:
    assert path.is_file(), f"Quadlet unit must exist at {path}"
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections.setdefault(current, [])
            continue
        assert current is not None, f"Directive outside section: {line}"
        sections[current].append(line)
    return sections


def test_bridged_quadlet_unit_enforces_hardening_guardrails() -> None:
    sections = _parse_quadlet_sections(QUADLET_BRIDGED_FILE)
    assert {"Unit", "Container", "Service", "Install"}.issubset(sections.keys())

    unit_lines = sections["Unit"]
    assert any(line.startswith("Description=") for line in unit_lines)
    assert "After=network-online.target" in unit_lines
    assert "Wants=network-online.target" in unit_lines

    container_lines = sections["Container"]
    for required_directive in (
        "Image=localhost/netrecon-mcp:0.1.0",
        "PublishPort=127.0.0.1:8080:8080",
        "User=10001",
        "Group=10001",
        "ReadOnly=true",
        "ReadOnlyTmpfs=false",
        "Tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
        "NoNewPrivileges=true",
        "DropCapability=ALL",
        "PidsLimit=128",
        "Memory=256m",
        "PodmanArgs=--memory-swap=256m --cpus=1 --init",
        "Secret=netrecon_token,type=mount,target=/run/secrets/netrecon_token,uid=10001,gid=10001,mode=0400",
        "Environment=MCP_TRANSPORT=streamable-http",
        "Environment=MCP_BIND_HOST=0.0.0.0",
        "Environment=MCP_BIND_PORT=8080",
    ):
        assert required_directive in container_lines, (
            f"Missing required bridged Quadlet [Container] directive: {required_directive}"
        )

    add_cap_lines = [line for line in container_lines if line.startswith("AddCapability=")]
    assert add_cap_lines == [], f"Bridged Quadlet must not activate AddCapability: {add_cap_lines}"

    raw_text = QUADLET_BRIDGED_FILE.read_text(encoding="utf-8")
    assert not re.search(r"AddCapability\s*=\s*NET_RAW\b", raw_text, flags=re.IGNORECASE), (
        "NR-C2-L3: Bridged Quadlet must not contain AddCapability=NET_RAW anywhere (even commented)"
    )

    service_lines = sections["Service"]
    assert "Restart=on-failure" in service_lines

    install_lines = sections["Install"]
    assert any(
        line.startswith("WantedBy=")
        and "multi-user.target" in line
        and "default.target" in line
        for line in install_lines
    )


def test_bridged_quadlet_unit_forbids_host_network_privileged_and_extra_caps() -> None:
    sections = _parse_quadlet_sections(QUADLET_BRIDGED_FILE)
    active_lines = [line for lines in sections.values() for line in lines]
    active_text = "\n".join(active_lines)

    forbidden_patterns = [
        r"\bNetwork\s*=\s*host\b",
        r"\bprivileged\b",
        r"\bPrivileged\s*=\s*true\b",
        r"AddCapability\s*=\s*NET_RAW\b",
        r"--cap-add\b",
        r"\b(?:CAP_)?NET_ADMIN\b",
        r"\b(?:CAP_)?SYS_ADMIN\b",
        r"SecurityLabelDisable\s*=\s*true",
        r"MCP_TOKEN\s*=",
        r"BEARER_TOKEN\s*=",
    ]
    for pattern in forbidden_patterns:
        assert not re.search(pattern, active_text, flags=re.IGNORECASE), (
            f"Forbidden active directive matched in bridged Quadlet unit: {pattern}"
        )
    for line in sections["Container"]:
        if line.startswith("PodmanArgs="):
            assert "--cap-add" not in line.lower(), (
                f"Bridged Quadlet PodmanArgs must not include --cap-add: {line}"
            )


def test_quadlet_unit_enforces_hardening_guardrails() -> None:
    sections = _parse_quadlet_sections()
    assert {"Unit", "Container", "Service", "Install"}.issubset(sections.keys())

    unit_lines = sections["Unit"]
    assert any(line.startswith("Description=") for line in unit_lines)
    assert "After=network-online.target" in unit_lines
    assert "Wants=network-online.target" in unit_lines

    container_lines = sections["Container"]
    for required_directive in (
        "Image=localhost/netrecon-mcp:0.1.0",
        "Network=host",
        "User=10001",
        "Group=10001",
        "ReadOnly=true",
        "ReadOnlyTmpfs=false",
        "Tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
        "NoNewPrivileges=true",
        "DropCapability=ALL",
        "PidsLimit=64",
        "Memory=256m",
        "PodmanArgs=--memory-swap=256m --cpus=1 --init",
        "Secret=netrecon_token,type=mount,target=/run/secrets/netrecon_token,mode=0400,uid=10001,gid=10001",
        "Environment=MCP_TRANSPORT=streamable-http",
        "Environment=MCP_BIND_HOST=127.0.0.1",
        "Environment=MCP_BIND_PORT=8080",
        "Environment=MCP_ALLOWED_HOSTS=127.0.0.1:8080,localhost:8080",
    ):
        assert required_directive in container_lines, (
            f"Missing required Quadlet [Container] directive: {required_directive}"
        )

    add_cap_lines = [line for line in container_lines if line.startswith("AddCapability=")]
    assert add_cap_lines == [], f"Host-network Quadlet must not activate AddCapability: {add_cap_lines}"

    service_lines = sections["Service"]
    assert "Restart=on-failure" in service_lines

    install_lines = sections["Install"]
    assert any(
        line.startswith("WantedBy=") and "multi-user.target" in line
        for line in install_lines
    )


def test_quadlet_unit_forbids_dangerous_capabilities_and_wildcard_binds() -> None:
    sections = _parse_quadlet_sections()
    active_lines = [line for lines in sections.values() for line in lines]
    active_text = "\n".join(active_lines)

    forbidden_patterns = [
        r"AddCapability\s*=\s*NET_RAW\b",
        r"--cap-add\b",
        r"\b(?:CAP_)?NET_ADMIN\b",
        r"\b(?:CAP_)?SYS_ADMIN\b",
        r"\bPrivileged\s*=\s*true\b",
        r"--privileged",
        r"SecurityLabelDisable\s*=\s*true",
        r"MCP_BIND_HOST\s*=\s*0\.0\.0\.0\b",
        r"MCP_BIND_HOST\s*=\s*::(?:\s|$)",
        r"MCP_TOKEN\s*=",
        r"BEARER_TOKEN\s*=",
    ]
    for pattern in forbidden_patterns:
        assert not re.search(pattern, active_text, flags=re.IGNORECASE), (
            f"Forbidden active directive matched in Quadlet unit: {pattern}"
        )
    for line in sections["Container"]:
        if line.startswith("PodmanArgs="):
            assert "--cap-add" not in line.lower(), (
                f"Host Quadlet PodmanArgs must not include --cap-add: {line}"
            )
