"""Static hardening contract assertions for Containerfile and .containerignore (V-27)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from verify_srpm_and_licenses import format_oci_licenses_label

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTAINERFILE = REPO_ROOT / "Containerfile"
CONTAINERIGNORE = REPO_ROOT / ".containerignore"
NOTICE_FILE = REPO_ROOT / "NOTICE"
SOURCE_POINTERS_FILE = REPO_ROOT / "SOURCE-POINTERS.txt"
THIRD_PARTY_LICENSES_FILE = REPO_ROOT / "THIRD-PARTY-LICENSES"
RPM_MANIFEST_FILE = REPO_ROOT / "rpm-manifest.txt"
FCOS_POLICY_FILE = REPO_ROOT / "deploy" / "fcos" / "policy.json"
FCOS_REGISTRIES_FILE = REPO_ROOT / "deploy" / "fcos" / "registries.d" / "netrecon-mcp.yaml"
COSIGN_PUB_FILE = REPO_ROOT / "deploy" / "cosign.pub"

EXPECTED_BASE_IMAGE = (
    "registry.fedoraproject.org/fedora:44"
    "@sha256:b41ade077b5e1c683a42508e6a5735a85a07f22fd9840fa5738df83a2e77acba"
)
EXPECTED_BASE_DIGEST = "sha256:b41ade077b5e1c683a42508e6a5735a85a07f22fd9840fa5738df83a2e77acba"

EXPECTED_DISTRIBUTION_NOTICE_SHORT = (
    "netrecon-mcp and its container image cannot be shipped as a product or commercial product "
    "as is; internal use only unless you purchase an Nmap OEM license (https://nmap.org/oem/); "
    "BSD-3-Clause covers only netrecon-mcp's own code."
)

EXPECTED_DISTRIBUTION_NOTICE_VERBATIM = (
    "`netrecon-mcp`, including its container image, cannot be shipped as a product or commercial "
    "product as is. It is for internal use only unless you purchase a commercial Nmap license "
    "(Nmap OEM, https://nmap.org/oem/) from the Nmap project. The container image bundles Fedora's "
    "`nmap` package, which carries the Nmap license (`LicenseRef-Nmap`) and does not permit this "
    "as is. The `BSD-3-Clause` license covers only `netrecon-mcp`'s own code."
)


EXPECTED_SPDX_LICENSES = format_oci_licenses_label(REPO_ROOT / "rpm-manifest.txt")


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
    assert re.search(r"^ARG\s+VCS_REF(?:=.*)?$", content, flags=re.MULTILINE), (
        "Containerfile must declare ARG VCS_REF"
    )
    assert re.search(r"^ARG\s+BUILD_DATE(?:=.*)?$", content, flags=re.MULTILINE), (
        "Containerfile must declare ARG BUILD_DATE"
    )

    expected_description = (
        f"Hardened read-only network reconnaissance MCP server. "
        f"{EXPECTED_DISTRIBUTION_NOTICE_SHORT}"
    )
    for label_key in (
        'org.opencontainers.image.title="netrecon-mcp"',
        'org.opencontainers.image.version="0.1.0-rc.1"',
        f'org.opencontainers.image.description="{expected_description}"',
        f'com.avalonwavesoftware.notice.distribution="{EXPECTED_DISTRIBUTION_NOTICE_SHORT}"',
        'org.opencontainers.image.url="https://github.com/AvalonWaveSoftware/netrecon-mcp"',
        'org.opencontainers.image.vendor="AvalonWave Software"',
        'org.opencontainers.image.source="https://github.com/AvalonWaveSoftware/netrecon-mcp"',
        (
            'org.opencontainers.image.documentation="https://github.com/'
            'AvalonWaveSoftware/netrecon-mcp#readme"'
        ),
        'org.opencontainers.image.revision="${VCS_REF}"',
        'org.opencontainers.image.created="${BUILD_DATE}"',
        f'org.opencontainers.image.licenses="{EXPECTED_SPDX_LICENSES}"',
        'org.opencontainers.image.base.name="registry.fedoraproject.org/fedora:44"',
        f'org.opencontainers.image.base.digest="{EXPECTED_BASE_DIGEST}"',
    ):
        assert label_key in content, f"Missing exact OCI label: {label_key}"

    assert "see rpm-manifest.txt" not in content
    # §14: /app/rpm-manifest.txt must be generated live during image build, not statically copied.
    assert not re.search(
        r"^COPY\s+.*rpm-manifest\.txt\b",
        content,
        flags=re.MULTILINE,
    ), "Containerfile must generate /app/rpm-manifest.txt live rather than COPYing a static file"
    assert (
        "rpm -qa --qf '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}"
        "\\t%{SOURCERPM}\\t%{LICENSE}\\n'"
        " | LC_ALL=C sort > /app/rpm-manifest.txt"
    ) in content
    assert "test -s /app/rpm-manifest.txt" in content

    # §14: In-image license, notice, source-pointer, and RPM license-file inventory files.
    assert "test -s /usr/share/licenses/nmap/LICENSE" in content
    assert "test -s /usr/share/licenses/nmap-ncat/LICENSE" in content
    assert (
        "install -o 0 -g 0 -m 0444 /usr/share/licenses/nmap/LICENSE /app/licenses/NMAP-LICENSE.txt"
        in content
    )
    assert (
        "rpm -qa -L | grep -v '^(contains no files)$' | LC_ALL=C sort -u "
        "> /app/licenses/rpm-license-files.txt"
    ) in content
    assert "test -s /app/licenses/rpm-license-files.txt" in content
    assert re.search(
        r"^COPY\s+--chown=0:0\s+--chmod=0444\s+LICENSE\s+/app/LICENSE\s*$",
        content,
        flags=re.MULTILINE,
    ), "Containerfile must install /app/LICENSE with 0444"
    assert re.search(
        r"^COPY\s+--chown=0:0\s+--chmod=0444\s+NOTICE\s+/app/licenses/NOTICE\s*$",
        content,
        flags=re.MULTILINE,
    ), "Containerfile must install /app/licenses/NOTICE with 0444"
    assert re.search(
        r"^COPY\s+--chown=0:0\s+--chmod=0444\s+SOURCE-POINTERS\.txt\s+"
        r"/app/licenses/SOURCE-POINTERS\.txt\s*$",
        content,
        flags=re.MULTILINE,
    ), "Containerfile must install /app/licenses/SOURCE-POINTERS.txt with 0444"
    assert RPM_MANIFEST_FILE.is_file(), "rpm-manifest.txt must exist at repo root"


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
    assert re.search(
        r"mkdir\s+-p\s+/etc/netrecon\s*&&\s*chmod\s+0555\s+/etc/netrecon",
        content,
    ), "DEP-B-01: Containerfile must create /etc/netrecon with chmod 0555"
    assert re.search(
        r"mkdir\s+-p\s+/run/secrets\s*&&\s*chmod\s+0555\s+/run/secrets",
        content,
    ), "Containerfile must create /run/secrets with chmod 0555"
    assert re.search(
        r"chown\s+0:0\s+/run/secrets\b",
        content,
    ), "Containerfile must set /run/secrets ownership to 0:0"
    assert "netrecon_mcp_bearer_token" not in content
    assert "WORKDIR /app" in content
    assert "EXPOSE 8080" in content


def test_hardened_env_and_exec_form_entrypoint() -> None:
    """NR-L-L2 / NR-K-I2 / T-M-CF-01 / SR-HARDEN-01 / V-27: Verify Containerfile ENV defaults and isolated Python flags."""
    content = _read_containerfile()
    for env_pair in (
        "MCP_TRANSPORT=streamable-http",
        "MCP_BIND_HOST=127.0.0.1",
        "MCP_BIND_PORT=8080",
    ):
        assert env_pair in content
    assert "MCP_TOKEN_FILE" not in content
    assert "netrecon_mcp_bearer_token" not in content
    assert "MCP_BIND_HOST=0.0.0.0" not in content
    assert "PYTHONDONTWRITEBYTECODE" not in content
    assert "PYTHONUNBUFFERED" not in content

    entrypoint_lines = [
        line.strip()
        for line in content.splitlines()
        if line.strip().upper().startswith("ENTRYPOINT ")
    ]
    assert len(entrypoint_lines) == 1
    raw_json = entrypoint_lines[0][len("ENTRYPOINT ") :].strip()
    parsed = json.loads(raw_json)
    assert parsed == ["/usr/bin/python3", "-I", "-u", "-B", "-m", "netrecon_mcp"]
    assert """/usr/bin/python3 -I -c 'import sysconfig; print(sysconfig.get_path("purelib", "rpm_prefix"))'""" in content
    assert 'cp -a /app/src/netrecon_mcp "${PURELIB}/netrecon_mcp"' in content
    assert 'chown -R 0:0 "${PURELIB}/netrecon_mcp"' in content
    assert 'find "${PURELIB}/netrecon_mcp" -type d -exec chmod 0555 {} +' in content
    assert 'find "${PURELIB}/netrecon_mcp" -type f -exec chmod 0444 {} +' in content


def test_containerfile_strips_suid_file_caps_and_dangerous_binaries() -> None:
    """NR-M8 / NR-P3-1: Strip SUID/SGID and capabilities, remove scripts, and keep ncat/nc."""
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
    # Exclude only the OCI licenses value, where curl is an SPDX identifier.
    content = re.sub(
        r'(?m)^(\s*org\.opencontainers\.image\.licenses=")[^"\n]*(")',
        r"\1\2",
        content,
    )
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


@pytest.mark.parametrize(
    "forbidden",
    [
        "pip install", "pip3 install", "uv pip", "curl", "wget", "chmod 777",
        "setcap", "MCP_TOKEN=", "BEARER_TOKEN=", "API_KEY=", "SECRET_KEY=",
    ],
)
def test_forbidden_patterns_on_label_continuation_lines_are_scanned(
    monkeypatch: pytest.MonkeyPatch, forbidden: str
) -> None:
    content = (
        'LABEL org.opencontainers.image.title="test" \\\n'
        '    org.opencontainers.image.licenses="MIT AND curl" \\\n'
        f'    org.example.extra="{forbidden}"\n'
    )
    monkeypatch.setitem(globals(), "_read_containerfile", lambda: content)
    with pytest.raises(AssertionError, match="Forbidden pattern matched"):
        test_no_pypi_compilers_dangerous_tools_or_hardcoded_secrets()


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


def _parse_rpm_manifest(text: str) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        cols = line.split("\t")
        assert len(cols) == 3, f"rpm-manifest.txt:{lineno}: Expected 3 tab-separated columns"
        rows.append((cols[0], cols[1], cols[2]))
    return rows


def _parse_third_party_licenses_rows(text: str) -> list[tuple[str, str]]:
    lines = text.splitlines()
    try:
        header_idx = lines.index("NEVRA\tLICENSE")
    except ValueError as exc:
        raise AssertionError("THIRD-PARTY-LICENSES missing 'NEVRA\\tLICENSE' header") from exc
    rows: list[tuple[str, str]] = []
    for lineno, line in enumerate(lines[header_idx + 1 :], start=header_idx + 2):
        if not line.strip():
            continue
        cols = line.split("\t")
        assert len(cols) == 2, f"THIRD-PARTY-LICENSES:{lineno}: Expected 2 tab-separated columns"
        rows.append((cols[0], cols[1]))
    return rows


def _validate_source_pointers_match_manifest(
    source_pointers_text: str,
    manifest_rows: list[tuple[str, str, str]],
) -> None:
    """§14: Verify bundled Nmap NEVRAs and SRPMs match the manifest."""
    manifest_by_nevra = {nevra: srpm for nevra, srpm, _lic in manifest_rows}
    nmap_rows = {
        nevra: srpm
        for nevra, srpm, _lic in manifest_rows
        if nevra.startswith(("nmap-", "nmap-ncat-"))
    }
    assert len(nmap_rows) >= 2, "rpm-manifest.txt must list nmap and nmap-ncat packages"

    for nevra in nmap_rows:
        assert nevra in source_pointers_text, (
            f"SOURCE-POINTERS.txt missing bundled Nmap NEVRA from rpm-manifest.txt: {nevra}"
        )

    referenced_srpms = re.findall(r"\b(nmap-[^\s/]+\.src\.rpm)\b", source_pointers_text)
    assert referenced_srpms, "SOURCE-POINTERS.txt must reference the matching Nmap SRPM filename"
    expected_srpms = set(nmap_rows.values())
    for ref_srpm in referenced_srpms:
        assert ref_srpm in expected_srpms, (
            f"SOURCE-POINTERS.txt SRPM {ref_srpm!r} does not match rpm-manifest.txt "
            f"{sorted(expected_srpms)!r}"
        )

    referenced_nevras = re.findall(
        r"\b(nmap(?:-ncat)?-\d+:[^\s]+\.(?:x86_64|noarch|aarch64))\b",
        source_pointers_text,
    )
    assert referenced_nevras, "SOURCE-POINTERS.txt must list bundled Nmap package NEVRAs"
    for ref_nevra in referenced_nevras:
        assert ref_nevra in manifest_by_nevra, (
            f"SOURCE-POINTERS.txt NEVRA {ref_nevra!r} does not match rpm-manifest.txt"
        )


def test_notice_contains_exact_distribution_notice() -> None:
    """§14 / §6.1: NOTICE carries the verbatim distribution notice with backticks."""
    assert NOTICE_FILE.is_file(), "NOTICE must exist at repository root"
    text = NOTICE_FILE.read_text(encoding="utf-8")
    assert EXPECTED_DISTRIBUTION_NOTICE_VERBATIM in text
    assert "/app/licenses/NMAP-LICENSE.txt" in text
    assert "/app/licenses/SOURCE-POINTERS.txt" in text


def test_source_pointers_contract_and_manifest_consistency() -> None:
    """§14: SOURCE-POINTERS.txt lists upstream pointers, caveats, and matches rpm-manifest.txt."""
    assert SOURCE_POINTERS_FILE.is_file(), "SOURCE-POINTERS.txt must exist at repository root"
    assert RPM_MANIFEST_FILE.is_file(), "rpm-manifest.txt must exist at repository root"
    text = SOURCE_POINTERS_FILE.read_text(encoding="utf-8")
    manifest_rows = _parse_rpm_manifest(RPM_MANIFEST_FILE.read_text(encoding="utf-8"))

    for required in (
        "https://github.com/AvalonWaveSoftware/netrecon-mcp",
        "org.opencontainers.image.revision",
        "LicenseRef-Nmap",
        "/app/licenses/NMAP-LICENSE.txt",
        "https://kojipkgs.fedoraproject.org/packages/nmap/",
        "https://nmap.org/dist/nmap-",
        "/usr/share/nmap/scripts",
        "/app/LICENSE",
        "/app/licenses/NOTICE",
        "/app/rpm-manifest.txt",
        "/app/licenses/rpm-license-files.txt",
        "corresponding-source",
    ):
        assert required in text, f"SOURCE-POINTERS.txt missing required reference: {required!r}"

    _validate_source_pointers_match_manifest(text, manifest_rows)


def test_source_pointers_validator_catches_mismatched_srpm_nevra() -> None:
    """§14: Mismatched SRPM or NEVRA in SOURCE-POINTERS.txt fails."""
    text = SOURCE_POINTERS_FILE.read_text(encoding="utf-8")
    manifest_rows = _parse_rpm_manifest(RPM_MANIFEST_FILE.read_text(encoding="utf-8"))

    mutated_srpm = text.replace("nmap-7.92-11.fc44.src.rpm", "nmap-7.95-1.fc44.src.rpm")
    assert mutated_srpm != text
    with pytest.raises(AssertionError, match="does not match rpm-manifest.txt"):
        _validate_source_pointers_match_manifest(mutated_srpm, manifest_rows)

    mutated_nevra = text.replace("nmap-4:7.92-11.fc44.x86_64", "nmap-4:7.95-1.fc44.x86_64")
    assert mutated_nevra != text
    with pytest.raises(AssertionError, match="missing bundled Nmap NEVRA"):
        _validate_source_pointers_match_manifest(mutated_nevra, manifest_rows)


def test_fcos_policy_json_enforces_fail_closed_sigstore_verification() -> None:
    """§14: Policy rejects by default and requires exact repository signatures."""
    assert FCOS_POLICY_FILE.is_file(), "deploy/fcos/policy.json must exist"
    def no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = {}
        for key, value in pairs:
            assert key not in result, f"Duplicate JSON key: {key}"
            result[key] = value
        return result

    policy = json.loads(
        FCOS_POLICY_FILE.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates
    )
    repo = "ghcr.io/avalonwavesoftware/netrecon-mcp"
    assert policy == {
        "default": [{"type": "reject"}],
        "transports": {
            "docker": {repo: [{
                "type": "sigstoreSigned",
                "keyPath": "/etc/pki/containers/netrecon-mcp-cosign.pub",
                "signedIdentity": {"type": "exactRepository", "dockerRepository": repo},
            }]},
        },
    }


def test_fcos_registries_d_enables_sigstore_attachments() -> None:
    """§14: deploy/fcos/registries.d/netrecon-mcp.yaml enables use-sigstore-attachments."""
    assert FCOS_REGISTRIES_FILE.is_file(), (
        "deploy/fcos/registries.d/netrecon-mcp.yaml must exist"
    )
    lines = [
        line.rstrip()
        for line in FCOS_REGISTRIES_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert lines == [
        "docker:",
        "  ghcr.io/avalonwavesoftware/netrecon-mcp:",
        "    use-sigstore-attachments: true",
    ]


def test_cosign_pub_has_public_pem_and_no_private_key() -> None:
    """§14: Cosign public key must have a public PEM block, never a private key."""
    assert COSIGN_PUB_FILE.is_file(), "deploy/cosign.pub must exist"
    text = COSIGN_PUB_FILE.read_text(encoding="utf-8")
    assert "-----BEGIN PUBLIC KEY-----" in text
    assert "-----END PUBLIC KEY-----" in text
    assert "PRIVATE KEY" not in text
    non_comment = _strip_comments(text)
    assert "PRIVATE KEY" not in non_comment.upper()
    assert not re.search(r"BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY", text, flags=re.IGNORECASE)


def test_third_party_licenses_matches_rpm_manifest_199_entries_and_notice() -> None:
    """§14: License inventory carries the notice and matches all 199 manifest entries."""
    assert THIRD_PARTY_LICENSES_FILE.is_file(), "THIRD-PARTY-LICENSES must exist at repo root"
    assert RPM_MANIFEST_FILE.is_file(), "rpm-manifest.txt must exist at repo root"

    manifest_text = RPM_MANIFEST_FILE.read_text(encoding="utf-8")
    manifest_rows = _parse_rpm_manifest(manifest_text)
    assert len(manifest_rows) == 199, f"Expected 199 RPM manifest entries, got {len(manifest_rows)}"

    manifest_lines = [line for line in manifest_text.splitlines() if line.strip()]
    assert manifest_lines == sorted(manifest_lines, key=lambda s: s.encode("utf-8")), (
        "rpm-manifest.txt must be sorted in LC_ALL=C byte order"
    )

    tpl_text = THIRD_PARTY_LICENSES_FILE.read_text(encoding="utf-8")
    assert EXPECTED_DISTRIBUTION_NOTICE_VERBATIM in tpl_text
    tpl_rows = _parse_third_party_licenses_rows(tpl_text)
    assert len(tpl_rows) == 199, f"Expected 199 THIRD-PARTY-LICENSES entries, got {len(tpl_rows)}"

    expected_pairs = [(nevra, lic) for nevra, _srpm, lic in manifest_rows]
    assert tpl_rows == expected_pairs, (
        "THIRD-PARTY-LICENSES entries must exactly match rpm-manifest.txt (NEVRA, LICENSE) pairs"
    )
