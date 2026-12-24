"""Static hardening contract assertions for Containerfile, Quadlet, and .containerignore (V-27)."""

from __future__ import annotations

import json
import sys
import posixpath
import re
import shlex
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from verify_srpm_and_licenses import format_oci_licenses_label  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTAINERFILE = REPO_ROOT / "Containerfile"
CONTAINERIGNORE = REPO_ROOT / ".containerignore"
QUADLET_BRIDGED_FILE = REPO_ROOT / "deploy" / "netrecon-mcp.container"
QUADLET_FILE = REPO_ROOT / "deploy" / "netrecon-mcp-host.container"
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
        'org.opencontainers.image.documentation="https://github.com/'
        'AvalonWaveSoftware/netrecon-mcp#readme"',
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
    assert "WORKDIR /app" in content
    assert "EXPOSE 8080" in content


def test_hardened_env_and_exec_form_entrypoint() -> None:
    """NR-L-L2 / NR-K-I2 / MCP_TOKEN_FILE default / T-M-CF-01 / SR-HARDEN-01 / V-27: Verify Containerfile ENV defaults and isolated Python flags."""
    content = _read_containerfile()
    for env_pair in (
        "MCP_TOKEN_FILE=/run/secrets/netrecon_mcp_bearer_token",
        "MCP_TRANSPORT=streamable-http",
        "MCP_BIND_HOST=127.0.0.1",
        "MCP_BIND_PORT=8080",
    ):
        assert env_pair in content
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


SINGLE_VALUED_SECURITY_KEYS: frozenset[str] = frozenset(
    {
        "Privileged",
        "DropCapability",
        "NoNewPrivileges",
        "ReadOnly",
        "ReadOnlyTmpfs",
        "User",
        "Group",
        "Network",
        "SecurityLabelDisable",
        "Restart",
        "RestartSec",
        "StartLimitIntervalSec",
        "StartLimitBurst",
        "SuccessExitStatus",
        "PidsLimit",
        "Memory",
        "Image",
    }
)
SINGLE_VALUED_SECURITY_KEYS_LOWER: frozenset[str] = frozenset(
    key.lower() for key in SINGLE_VALUED_SECURITY_KEYS
)
DANGEROUS_BOOLEAN_KEYS_LOWER: frozenset[str] = frozenset(
    {
        "privileged",
        "securitylabeldisable",
    }
)
TRUTHY_BOOLEAN_ALIASES: frozenset[str] = frozenset({"true", "1", "yes", "on", "y", "t"})
ALLOWED_PODMAN_ARGS: frozenset[str] = frozenset(
    {
        "--memory-swap=256m",
        "--cpus=1",
        "--init",
    }
)
SINGLE_UNIT_INSTALL_COMMENT_RE = re.compile(
    r"(?:"
    r"(?:install|deploy|enable|use)\b.{0,40}\b(?:only\s+one|a\s+single)\b"
    r"|\bonly\s+(?:install|deploy|enable|use)\s+one\b"
    r"|\b(?:do\s+not|never)\s+(?:install|deploy|enable|run)\s+both\b"
    r"|\b(?:install|deploy|enable)\b.{0,80}\b(?:not|never)\s+both\b"
    r"|\b(?:only\s+one|a\s+single)\b.{0,30}\b(?:unit|quadlet|profile|container)\b"
    r")",
    flags=re.IGNORECASE | re.DOTALL,
)
_SYSTEMD_DURATION_RE = re.compile(
    r"^\s*(?P<value>\d+(?:\.\d+)?)\s*(?P<unit>ms|s|sec|seconds?|m|min|minutes?|h|hr|hours?)?\s*$",
    flags=re.IGNORECASE,
)


def _parse_quadlet_text(
    text: str,
    *,
    source: str = "<quadlet>",
) -> dict[str, list[tuple[str, str]]]:
    """Strictly parse every non-empty, non-comment Quadlet line into (key, value) pairs."""
    sections: dict[str, list[tuple[str, str]]] = {}
    current: str | None = None
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section_name = line[1:-1].strip()
            assert section_name, f"{source}:{lineno}: Empty Quadlet section header"
            current = section_name
            sections.setdefault(current, [])
            continue
        assert current is not None, f"{source}:{lineno}: Directive outside section: {line}"
        key, sep, val = line.partition("=")
        assert sep == "=", f"{source}:{lineno}: Malformed Quadlet directive (missing '='): {line}"
        key = key.strip()
        val = val.strip()
        assert key, f"{source}:{lineno}: Empty directive key in Quadlet line: {line}"
        assert val, f"{source}:{lineno}: Empty directive value (reset) in Quadlet line: {line}"
        sections[current].append((key, val))
    return sections


def _parse_quadlet_sections(path: Path = QUADLET_FILE) -> dict[str, list[tuple[str, str]]]:
    assert path.is_file(), f"Quadlet unit must exist at {path}"
    return _parse_quadlet_text(path.read_text(encoding="utf-8"), source=str(path))


def _parse_systemd_seconds(raw: str) -> float:
    match = _SYSTEMD_DURATION_RE.match(raw)
    assert match is not None, f"Unsupported systemd duration format: {raw!r}"
    value = float(match.group("value"))
    unit = (match.group("unit") or "s").lower()
    if unit == "ms":
        return value / 1000.0
    if unit in {"s", "sec", "second", "seconds"}:
        return value
    if unit in {"m", "min", "minute", "minutes"}:
        return value * 60.0
    if unit in {"h", "hr", "hour", "hours"}:
        return value * 3600.0
    raise AssertionError(f"Unsupported systemd duration unit: {unit!r}")


def _get_single_value(
    entries: list[tuple[str, str]],
    key: str,
    *,
    section: str,
    source: str,
) -> str:
    matches = [val for entry_key, val in entries if entry_key == key]
    assert len(matches) == 1, (
        f"{source} [{section}]: Expected exactly one {key!r} directive, found {len(matches)}"
    )
    return matches[0]


def _parse_environment_entries(
    container_entries: list[tuple[str, str]],
    *,
    source: str,
) -> dict[str, str]:
    env_map: dict[str, str] = {}
    for key, val in container_entries:
        if key != "Environment":
            continue
        try:
            assignments = shlex.split(val)
        except ValueError as exc:
            raise AssertionError(
                f"{source} [Container]: Malformed Environment directive {val!r}: {exc}"
            ) from exc
        assert assignments, f"{source} [Container]: Empty Environment directive"
        for assignment in assignments:
            env_key, sep, env_val = assignment.partition("=")
            assert sep == "=", (
                f"{source} [Container]: Malformed Environment entry (missing '='): {assignment!r}"
            )
            env_key = env_key.strip()
            env_val = env_val.strip()
            assert env_key, f"{source} [Container]: Empty Environment variable name: {assignment!r}"
            assert env_key not in env_map, (
                f"{source} [Container]: Duplicate Environment key {env_key!r}"
            )
            env_map[env_key] = env_val
    return env_map


def _parse_secret_options(secret_val: str, *, source: str) -> tuple[str, dict[str, str]]:
    parts = [part.strip() for part in secret_val.split(",") if part.strip()]
    assert parts, f"{source} [Container]: Empty Secret directive"
    secret_name = parts[0]
    opts: dict[str, str] = {}
    for item in parts[1:]:
        opt_key, sep, opt_val = item.partition("=")
        assert sep == "=", (
            f"{source} [Container]: Malformed Secret option {item!r} in {secret_val!r}"
        )
        opt_key = opt_key.strip()
        opt_val = opt_val.strip()
        assert opt_key not in opts, (
            f"{source} [Container]: Duplicate Secret option {opt_key!r} in {secret_val!r}"
        )
        opts[opt_key] = opt_val
    return secret_name, opts


def _is_under_run(path: str) -> bool:
    normalized = posixpath.normpath(path)
    return normalized == "/run" or normalized.startswith("/run/")


def _assert_secret_and_token_file_match(
    container_entries: list[tuple[str, str]],
    env_map: dict[str, str],
    *,
    source: str,
) -> None:
    """DEP-B-01: Enforce ReadOnly=true vs /run Secret target and Secret target == MCP_TOKEN_FILE."""
    readonly_vals = [val for key, val in container_entries if key.lower() == "readonly"]
    is_readonly = any(val.lower() in TRUTHY_BOOLEAN_ALIASES for val in readonly_vals)

    secret_vals = [val for key, val in container_entries if key.lower() == "secret"]
    secret_targets: list[str] = []
    for secret_val in secret_vals:
        secret_name, opts = _parse_secret_options(secret_val, source=source)
        target = opts.get("target")
        if is_readonly:
            if target is None:
                raise AssertionError(
                    f"{source} [Container]: DEP-B-01 ReadOnly=true cannot be combined with "
                    f"default /run/secrets target for Secret={secret_name!r}"
                )
            if _is_under_run(target) and target != "/run/secrets/netrecon_mcp_bearer_token":
                raise AssertionError(
                    f"{source} [Container]: DEP-B-01 ReadOnly=true cannot be combined with "
                    f"Secret target under /run: {target!r}"
                )
        if target is not None:
            secret_targets.append(target)

    token_file = env_map.get("MCP_TOKEN_FILE")
    if secret_targets and token_file is not None:
        assert token_file in secret_targets, (
            f"{source} [Container]: DEP-B-01 MCP_TOKEN_FILE={token_file!r} does not match "
            f"Secret target(s) {secret_targets!r}"
        )


def _assert_secret_directive(
    container_entries: list[tuple[str, str]],
    env_map: dict[str, str],
    *,
    source: str,
) -> None:
    """QA-K-M3 / NR-K-M9 / NR-L-L1: Base Quadlets omit hardcoded Secret= (supplied via 10-static-token.conf drop-in)."""
    secret_vals = [val for key, val in container_entries if key.lower() == "secret"]
    assert secret_vals == [], (
        f"{source} [Container]: QA-K-M3/NR-K-M9 forbids hardcoded Secret= in base Quadlet, "
        f"got {secret_vals}"
    )
    assert env_map.get("MCP_TOKEN_FILE") == "/run/secrets/netrecon_mcp_bearer_token", (
        f"{source} [Container]: DEP-B-01 requires Environment=MCP_TOKEN_FILE=/run/secrets/netrecon_mcp_bearer_token, "
        f"got {env_map.get('MCP_TOKEN_FILE')!r}"
    )
    _assert_secret_and_token_file_match(container_entries, env_map, source=source)


def _validate_quadlet_security_invariants(
    sections: dict[str, list[tuple[str, str]]],
    *,
    source: str,
) -> None:
    """Enforce NR-C2-L5 strict key=value, duplicate, boolean-alias, and PodmanArgs invariants."""
    podman_arg_tokens: list[str] = []

    for section_name, entries in sections.items():
        seen_single_keys: dict[str, str] = {}
        for key, val in entries:
            key_lower = key.lower()
            if key_lower in SINGLE_VALUED_SECURITY_KEYS_LOWER:
                assert key_lower not in seen_single_keys, (
                    f"{source} [{section_name}]: Duplicate single-valued security key "
                    f"{key!r} (previously seen as {seen_single_keys[key_lower]!r})"
                )
                seen_single_keys[key_lower] = key

            assert key_lower != "addcapability", (
                f"{source} [{section_name}]: Forbidden AddCapability directive: {key}={val}"
            )

            if key_lower in DANGEROUS_BOOLEAN_KEYS_LOWER:
                assert val.lower() not in TRUTHY_BOOLEAN_ALIASES, (
                    f"{source} [{section_name}]: Forbidden truthy value {val!r} "
                    f"for dangerous key {key!r}"
                )

            if key_lower == "podmanargs":
                assert section_name == "Container", (
                    f"{source} [{section_name}]: PodmanArgs is only permitted in [Container]"
                )
                try:
                    tokens = shlex.split(val)
                except ValueError as exc:
                    raise AssertionError(
                        f"{source} [Container]: Malformed PodmanArgs {val!r}: {exc}"
                    ) from exc
                podman_arg_tokens.extend(tokens)

    allowed_env = {"--env=" + name for name in ("MCP_OAUTH_ISSUERS", "MCP_OAUTH_AUDIENCES", "MCP_OAUTH_REQUIRED_SCOPES", "MCP_OAUTH_ALLOWED_TENANT_IDS", "MCP_OAUTH_ALLOWED_CLIENT_IDS", "MCP_PUBLIC_ORIGIN", "MCP_TRUSTED_PROXIES", "MCP_ALLOWED_CIDRS", "MCP_ALLOWED_HOSTS", "MCP_TOKEN_FILE")}
    unexpected_tokens = [tok for tok in podman_arg_tokens if tok not in ALLOWED_PODMAN_ARGS | allowed_env]
    assert not unexpected_tokens, (
        f"{source} [Container]: Disallowed PodmanArgs tokens: {unexpected_tokens}; "
        f"only {sorted(ALLOWED_PODMAN_ARGS)} are allowed"
    )
    assert len(podman_arg_tokens) == len(set(podman_arg_tokens)), (
        f"{source} [Container]: Duplicate PodmanArgs tokens: {podman_arg_tokens}"
    )
    assert set(podman_arg_tokens) - allowed_env == ALLOWED_PODMAN_ARGS, (
        f"{source} [Container]: PodmanArgs tokens {sorted(set(podman_arg_tokens))} "
        f"must exactly match {sorted(ALLOWED_PODMAN_ARGS)}"
    )

    if "Container" in sections:
        container_entries = sections["Container"]
        env_map = _parse_environment_entries(container_entries, source=source)
        _assert_secret_and_token_file_match(container_entries, env_map, source=source)


def _assert_start_limit_reachable(
    start_limit_interval_raw: str,
    restart_sec_raw: str,
    start_limit_burst_raw: str,
    *,
    source: str,
) -> None:
    start_limit_interval_sec = _parse_systemd_seconds(start_limit_interval_raw)
    restart_sec = _parse_systemd_seconds(restart_sec_raw)
    start_limit_burst = int(start_limit_burst_raw)
    assert start_limit_burst > 0, (
        f"{source}: F-08 StartLimitBurst must be positive, got {start_limit_burst}"
    )
    assert restart_sec > 0, f"{source}: F-08 RestartSec must be positive, got {restart_sec}s"
    assert start_limit_interval_sec > restart_sec * start_limit_burst, (
        f"{source}: F-08 StartLimitIntervalSec ({start_limit_interval_sec}s) must exceed "
        f"RestartSec ({restart_sec}s) * StartLimitBurst ({start_limit_burst}) "
        f"so the restart burst limit is reachable"
    )


def _assert_restart_policy_and_start_limits(
    sections: dict[str, list[tuple[str, str]]],
    *,
    source: str,
) -> None:
    """Enforce F-08 restart/start-limit reachability and DEP-A-02 clean SIGTERM exit status."""
    unit_entries = sections["Unit"]
    service_entries = sections["Service"]

    start_limit_interval_raw = _get_single_value(
        unit_entries, "StartLimitIntervalSec", section="Unit", source=source
    )
    start_limit_burst_raw = _get_single_value(
        unit_entries, "StartLimitBurst", section="Unit", source=source
    )
    assert start_limit_interval_raw == "60s", (
        f"{source} [Unit]: F-08 requires StartLimitIntervalSec=60s, "
        f"got {start_limit_interval_raw!r}"
    )
    assert start_limit_burst_raw == "10", (
        f"{source} [Unit]: F-08 requires StartLimitBurst=10, got {start_limit_burst_raw!r}"
    )

    restart_val = _get_single_value(service_entries, "Restart", section="Service", source=source)
    restart_sec_raw = _get_single_value(
        service_entries, "RestartSec", section="Service", source=source
    )
    success_exit_status = _get_single_value(
        service_entries, "SuccessExitStatus", section="Service", source=source
    )
    assert restart_val == "on-failure", (
        f"{source} [Service]: F-08 requires Restart=on-failure, got {restart_val!r}"
    )
    assert restart_sec_raw == "5s", (
        f"{source} [Service]: F-08 requires RestartSec=5s, got {restart_sec_raw!r}"
    )
    assert success_exit_status == "143", (
        f"{source} [Service]: DEP-A-02 requires SuccessExitStatus=143, got {success_exit_status!r}"
    )

    _assert_start_limit_reachable(
        start_limit_interval_raw,
        restart_sec_raw,
        start_limit_burst_raw,
        source=source,
    )


def _assert_single_unit_operator_comment(raw_text: str, *, source: str) -> None:
    """Enforce DEP-A-01 operator comment instructing to install only one unit."""
    comment_text = "\n".join(
        line.lstrip("#; ").strip()
        for line in raw_text.splitlines()
        if line.lstrip().startswith(("#", ";"))
    )
    assert SINGLE_UNIT_INSTALL_COMMENT_RE.search(comment_text), (
        f"{source}: DEP-A-01 requires a comment instructing operators to install only one unit"
    )


def test_bridged_quadlet_unit_enforces_hardening_guardrails() -> None:
    source = str(QUADLET_BRIDGED_FILE)
    raw_text = QUADLET_BRIDGED_FILE.read_text(encoding="utf-8")
    sections = _parse_quadlet_sections(QUADLET_BRIDGED_FILE)
    assert {"Unit", "Container", "Service", "Install"}.issubset(sections.keys())
    _validate_quadlet_security_invariants(sections, source=source)

    unit_entries = sections["Unit"]
    assert any(key == "Description" and val for key, val in unit_entries)
    assert not any(
        key in {"After", "Wants"} and "network-online.target" in val.split()
        for key, val in unit_entries
    ), "DEP-B-02: Bridged Quadlet must not declare After= or Wants=network-online.target"

    conflict_tokens = [
        tok for key, val in unit_entries if key == "Conflicts" for tok in val.split()
    ]
    assert "netrecon-mcp-host.service" in conflict_tokens, (
        "DEP-A-01: Bridged Quadlet [Unit] must declare Conflicts=netrecon-mcp-host.service"
    )
    assert (
        "ConditionPathExists",
        "|/etc/containers/systemd/netrecon-mcp.container.d/10-static-token.conf",
    ) in unit_entries
    assert (
        "ConditionPathExists",
        "|/etc/systemd/system/netrecon-mcp.service.d/oauth.conf",
    ) in unit_entries
    assert "/var/lib/containers/storage/secrets" not in raw_text
    _assert_single_unit_operator_comment(raw_text, source=source)
    _assert_restart_policy_and_start_limits(sections, source=source)

    assert not sections.get("Quadlet")
    assert not any(key == "DefaultDependencies" for key, _ in unit_entries)
    assert not re.search(r"label\s*=\s*disable|SecurityLabelDisable\s*=\s*true",
                         raw_text, re.IGNORECASE)
    container_entries = sections["Container"]
    image = _get_single_value(container_entries, "Image", section="Container", source=source)
    assert image == "ghcr.io/avalonwavesoftware/netrecon-mcp@sha256:<RELEASE_DIGEST>"
    expected_single = {
        "Pull": "missing",
        "UserNS": "auto",
        "User": "10001:10001",
        "ReadOnly": "true",
        "ReadOnlyTmpfs": "false",
        "NoNewPrivileges": "true",
        "DropCapability": "ALL",
        "PidsLimit": "128",
        "Memory": "256m",
    }
    for key, expected_val in expected_single.items():
        actual_val = _get_single_value(container_entries, key, section="Container", source=source)
        assert actual_val == expected_val, (
            f"Bridged Quadlet [Container] {key} expected {expected_val!r}, got {actual_val!r}"
        )

    assert ("PublishPort", "127.0.0.1:8080:8080") in container_entries
    assert ("Tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m") in container_entries

    env_map = _parse_environment_entries(container_entries, source=source)
    _assert_secret_directive(container_entries, env_map, source=source)
    assert env_map.get("MCP_TOKEN_FILE") == "/run/secrets/netrecon_mcp_bearer_token"
    assert env_map.get("MCP_TRANSPORT") == "streamable-http"
    assert env_map.get("MCP_BIND_HOST") == "0.0.0.0"
    assert env_map.get("MCP_BIND_PORT") == "8080"
    assert env_map.get("MCP_ALLOWED_HOSTS") == "127.0.0.1:8080,localhost:8080"

    assert not re.search(r"\b(?:CAP_)?NET_RAW\b", raw_text, flags=re.IGNORECASE), (
        "NR-C2-L3: Bridged Quadlet must not mention NET_RAW anywhere (even commented)"
    )
    assert not re.search(r"\bAddCapability\s*=", raw_text, flags=re.IGNORECASE), (
        "NR-C2-L3: Bridged Quadlet must not contain AddCapability= anywhere (even commented)"
    )

    install_entries = sections["Install"]
    wanted_by_tokens = [
        tok for key, val in install_entries if key == "WantedBy" for tok in val.split()
    ]
    assert "multi-user.target" in wanted_by_tokens
    assert "default.target" not in wanted_by_tokens


def test_bridged_quadlet_unit_forbids_host_network_privileged_and_extra_caps() -> None:
    source = str(QUADLET_BRIDGED_FILE)
    sections = _parse_quadlet_sections(QUADLET_BRIDGED_FILE)
    _validate_quadlet_security_invariants(sections, source=source)

    for key, val in sections["Container"]:
        if key.lower() == "network":
            assert val.lower() != "host", "Bridged Quadlet must not use Network=host"

    active_lines = [f"{k}={v}" for entries in sections.values() for k, v in entries]
    active_text = "\n".join(active_lines)

    forbidden_patterns = [
        r"\bNetwork\s*=\s*host\b",
        r"\bprivileged\b",
        r"\bPrivileged\s*=\s*(?:true|1|yes|on|y|t)\b",
        r"\bAddCapability\s*=",
        r"--cap-add\b",
        r"\b(?:CAP_)?NET_RAW\b",
        r"\b(?:CAP_)?NET_ADMIN\b",
        r"\b(?:CAP_)?SYS_ADMIN\b",
        r"\bSecurityLabelDisable\s*=\s*(?:true|1|yes|on|y|t)\b",
        r"\bMCP_TOKEN\s*=",
        r"\bBEARER_TOKEN\s*=",
    ]
    for pattern in forbidden_patterns:
        assert not re.search(pattern, active_text, flags=re.IGNORECASE), (
            f"Forbidden active directive matched in bridged Quadlet unit: {pattern}"
        )


def test_quadlet_unit_enforces_hardening_guardrails() -> None:
    source = str(QUADLET_FILE)
    raw_text = QUADLET_FILE.read_text(encoding="utf-8")
    sections = _parse_quadlet_sections(QUADLET_FILE)
    assert {"Unit", "Container", "Service", "Install"}.issubset(sections.keys())
    _validate_quadlet_security_invariants(sections, source=source)

    unit_entries = sections["Unit"]
    assert any(key == "Description" and val for key, val in unit_entries)
    assert not any(
        key in {"After", "Wants"} and "network-online.target" in val.split()
        for key, val in unit_entries
    ), "DEP-B-02: Host Quadlet must not declare After= or Wants=network-online.target"

    conflict_tokens = [
        tok for key, val in unit_entries if key == "Conflicts" for tok in val.split()
    ]
    assert "netrecon-mcp.service" in conflict_tokens, (
        "DEP-A-01: Host-network Quadlet [Unit] must declare Conflicts=netrecon-mcp.service"
    )
    assert (
        "ConditionPathExists",
        "|/etc/containers/systemd/netrecon-mcp-host.container.d/10-static-token.conf",
    ) in unit_entries
    assert (
        "ConditionPathExists",
        "|/etc/systemd/system/netrecon-mcp-host.service.d/oauth.conf",
    ) in unit_entries
    assert "/var/lib/containers/storage/secrets" not in raw_text
    _assert_single_unit_operator_comment(raw_text, source=source)
    _assert_restart_policy_and_start_limits(sections, source=source)

    assert not sections.get("Quadlet")
    assert not any(key == "DefaultDependencies" for key, _ in unit_entries)
    assert not re.search(r"label\s*=\s*disable|SecurityLabelDisable\s*=\s*true",
                         raw_text, re.IGNORECASE)
    container_entries = sections["Container"]
    image = _get_single_value(container_entries, "Image", section="Container", source=source)
    assert image == "ghcr.io/avalonwavesoftware/netrecon-mcp@sha256:<RELEASE_DIGEST>"
    expected_single = {
        "Pull": "missing",
        "UserNS": "auto",
        "Network": "host",
        "User": "10001:10001",
        "ReadOnly": "true",
        "ReadOnlyTmpfs": "false",
        "NoNewPrivileges": "true",
        "DropCapability": "ALL",
        "PidsLimit": "64",
        "Memory": "256m",
    }
    for key, expected_val in expected_single.items():
        actual_val = _get_single_value(container_entries, key, section="Container", source=source)
        assert actual_val == expected_val, (
            f"Host Quadlet [Container] {key} expected {expected_val!r}, got {actual_val!r}"
        )

    assert ("Tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m") in container_entries

    env_map = _parse_environment_entries(container_entries, source=source)
    _assert_secret_directive(container_entries, env_map, source=source)
    assert env_map.get("MCP_TOKEN_FILE") == "/run/secrets/netrecon_mcp_bearer_token"
    assert env_map.get("MCP_TRANSPORT") == "streamable-http"
    assert env_map.get("MCP_BIND_HOST") == "127.0.0.1"
    assert env_map.get("MCP_BIND_PORT") == "8080"
    assert env_map.get("MCP_ALLOWED_HOSTS") == "127.0.0.1:8080,localhost:8080"

    install_entries = sections["Install"]
    wanted_by_tokens = [
        tok for key, val in install_entries if key == "WantedBy" for tok in val.split()
    ]
    assert "multi-user.target" in wanted_by_tokens


def test_quadlet_unit_forbids_dangerous_capabilities_and_wildcard_binds() -> None:
    source = str(QUADLET_FILE)
    sections = _parse_quadlet_sections(QUADLET_FILE)
    _validate_quadlet_security_invariants(sections, source=source)

    env_map = _parse_environment_entries(sections["Container"], source=source)
    assert env_map.get("MCP_BIND_HOST") not in {"0.0.0.0", "::", "*", ""}

    active_lines = [f"{k}={v}" for entries in sections.values() for k, v in entries]
    active_text = "\n".join(active_lines)

    forbidden_patterns = [
        r"\bAddCapability\s*=",
        r"--cap-add\b",
        r"\b(?:CAP_)?NET_RAW\b",
        r"\b(?:CAP_)?NET_ADMIN\b",
        r"\b(?:CAP_)?SYS_ADMIN\b",
        r"\bPrivileged\s*=\s*(?:true|1|yes|on|y|t)\b",
        r"--privileged\b",
        r"\bSecurityLabelDisable\s*=\s*(?:true|1|yes|on|y|t)\b",
        r"\bMCP_BIND_HOST\s*=\s*0\.0\.0\.0\b",
        r"\bMCP_BIND_HOST\s*=\s*::(?:\s|$)",
        r"\bMCP_TOKEN\s*=",
        r"\bBEARER_TOKEN\s*=",
    ]
    for pattern in forbidden_patterns:
        assert not re.search(pattern, active_text, flags=re.IGNORECASE), (
            f"Forbidden active directive matched in Quadlet unit: {pattern}"
        )


def test_qa_k_m3_nr_k_m9_nr_l_l1_quadlets_dropin_conditions_and_no_hardcoded_secret() -> None:
    """QA-K-M3 / NR-K-M9 / NR-L-L1 / T-M-QUAD-01 / SR-AUTH-01 / V-27: Base Quadlets omit Secret= and gate on exact per-service drop-ins."""
    expected_conditions = (
        (
            QUADLET_BRIDGED_FILE,
            "|/etc/containers/systemd/netrecon-mcp.container.d/10-static-token.conf",
            "|/etc/systemd/system/netrecon-mcp.service.d/oauth.conf",
        ),
        (
            QUADLET_FILE,
            "|/etc/containers/systemd/netrecon-mcp-host.container.d/10-static-token.conf",
            "|/etc/systemd/system/netrecon-mcp-host.service.d/oauth.conf",
        ),
    )
    for path, static_cond, oauth_cond in expected_conditions:
        raw_text = path.read_text(encoding="utf-8")
        sections = _parse_quadlet_sections(path)
        conds = [val for key, val in sections["Unit"] if key == "ConditionPathExists"]
        assert conds == [static_cond, oauth_cond], f"{path}: unexpected ConditionPathExists {conds}"
        assert "/var/lib/containers/storage/secrets" not in raw_text
        assert not any(key.lower() == "secret" for key, _ in sections["Container"])


def _minimal_valid_quadlet_text() -> str:
    return "\n".join(
        [
            "[Unit]",
            "Description=test",
            "Conflicts=other.service",
            "StartLimitIntervalSec=60s",
            "StartLimitBurst=10",
            "",
            "[Container]",
            "Image=localhost/netrecon-mcp:0.1.0",
            "User=10001",
            "Group=10001",
            "ReadOnly=true",
            "ReadOnlyTmpfs=false",
            "NoNewPrivileges=true",
            "DropCapability=ALL",
            "PidsLimit=64",
            "Memory=256m",
            "PodmanArgs=--memory-swap=256m --cpus=1 --init",
            "",
            "[Service]",
            "Restart=on-failure",
            "RestartSec=5s",
            "SuccessExitStatus=143",
        ]
    )


def test_quadlet_parser_rejects_malformed_lines_and_duplicate_security_keys() -> None:
    with pytest.raises(AssertionError, match="missing '='"):
        _parse_quadlet_text("[Container]\nReadOnly true\n")

    with pytest.raises(AssertionError, match="Empty directive key"):
        _parse_quadlet_text("[Container]\n=true\n")

    with pytest.raises(AssertionError, match="Empty directive value"):
        _parse_quadlet_text("[Container]\nDropCapability=\n")

    base = _minimal_valid_quadlet_text()
    duplicate_cases = [
        ("[Container]", "ReadOnly = false"),
        ("[Container]", "DropCapability = NONE"),
        ("[Container]", "NoNewPrivileges = false"),
        ("[Container]", "ReadOnlyTmpfs = true"),
        ("[Container]", "User = 0"),
        ("[Container]", "Group = 0"),
        ("[Container]", "PidsLimit = 9999"),
        ("[Container]", "Memory = 8g"),
        ("[Unit]", "StartLimitIntervalSec = 10s"),
        ("[Unit]", "StartLimitBurst = 99"),
        ("[Service]", "Restart = always"),
        ("[Service]", "RestartSec = 60s"),
        ("[Service]", "SuccessExitStatus = 0"),
    ]
    for section, extra_line in duplicate_cases:
        mutated = base + f"\n{section}\n{extra_line}\n"
        parsed = _parse_quadlet_text(mutated)
        with pytest.raises(AssertionError, match="Duplicate single-valued security key"):
            _validate_quadlet_security_invariants(parsed, source="<duplicate-test>")

    for key, first_val, second_val in (
        ("Network", "slirp4netns", "host"),
        ("Privileged", "false", "false"),
        ("SecurityLabelDisable", "false", "false"),
    ):
        mutated = base + f"\n[Container]\n{key}={first_val}\n{key} = {second_val}\n"
        parsed = _parse_quadlet_text(mutated)
        with pytest.raises(AssertionError, match="Duplicate single-valued security key"):
            _validate_quadlet_security_invariants(parsed, source="<duplicate-test>")

    dup_env = (
        base
        + "\n[Container]\nEnvironment=MCP_BIND_HOST=127.0.0.1\nEnvironment=MCP_BIND_HOST=0.0.0.0\n"
    )
    parsed_dup_env = _parse_quadlet_text(dup_env)
    with pytest.raises(AssertionError, match="Duplicate Environment key"):
        _parse_environment_entries(parsed_dup_env["Container"], source="<dup-env-test>")


@pytest.mark.parametrize("key", ["Privileged", "privileged", "SecurityLabelDisable"])
@pytest.mark.parametrize("alias", ["true", "TRUE", "1", "yes", "YES", "on", "On"])
def test_quadlet_validator_rejects_truthy_dangerous_boolean_aliases(
    key: str,
    alias: str,
) -> None:
    mutated = _minimal_valid_quadlet_text() + f"\n[Container]\n{key} = {alias}\n"
    parsed = _parse_quadlet_text(mutated)
    with pytest.raises(AssertionError, match="Forbidden truthy value"):
        _validate_quadlet_security_invariants(parsed, source="<bool-alias-test>")


@pytest.mark.parametrize(
    "directive",
    [
        "[Container]\nAddCapability=NET_RAW\n",
        "[Container]\nAddCapability = NET_RAW\n",
        "[Container]\naddcapability = SYS_ADMIN\n",
        "[Service]\nAddCapability = NET_ADMIN\n",
    ],
)
def test_quadlet_validator_rejects_add_capability_anywhere(directive: str) -> None:
    mutated = _minimal_valid_quadlet_text() + "\n" + directive
    parsed = _parse_quadlet_text(mutated)
    with pytest.raises(AssertionError, match="Forbidden AddCapability"):
        _validate_quadlet_security_invariants(parsed, source="<add-cap-test>")


@pytest.mark.parametrize(
    "bad_podman_args",
    [
        "--memory-swap=256m --cpus=1 --init --cap-add=NET_RAW",
        "--memory-swap=256m --cpus=1 --init --cap-add NET_RAW",
        "--memory-swap=256m --cpus=1 --init --privileged",
        "--memory-swap=256m --cpus=1 --init --user=0",
        "--memory-swap=256m --cpus=1 --init --pid=host",
        "--memory-swap=256m --cpus=1 --init --security-opt=seccomp=unconfined",
        "--memory-swap=256m --cpus=1 --init --network=host",
        "--memory-swap=256m --cpus=1",
        "--memory-swap=256m --cpus=1 --init --init",
    ],
)
def test_quadlet_validator_enforces_strict_podman_args_allowlist(bad_podman_args: str) -> None:
    mutated = _minimal_valid_quadlet_text().replace(
        "PodmanArgs=--memory-swap=256m --cpus=1 --init",
        f"PodmanArgs={bad_podman_args}",
    )
    parsed = _parse_quadlet_text(mutated)
    with pytest.raises(AssertionError, match="PodmanArgs"):
        _validate_quadlet_security_invariants(parsed, source="<podman-args-test>")


def test_quadlet_validator_rejects_extra_podman_args_line() -> None:
    mutated = _minimal_valid_quadlet_text() + "\n[Container]\nPodmanArgs=--privileged\n"
    parsed = _parse_quadlet_text(mutated)
    with pytest.raises(AssertionError, match="Disallowed PodmanArgs"):
        _validate_quadlet_security_invariants(parsed, source="<split-podman-args-test>")


def test_start_limit_reachability_invariant_rejects_unreachable_limits() -> None:
    valid_sections = _parse_quadlet_text(_minimal_valid_quadlet_text())
    _assert_restart_policy_and_start_limits(valid_sections, source="<valid>")

    for interval, restart_sec, burst in (
        ("15s", "5s", "3"),
        ("10s", "5s", "3"),
        ("60s", "20s", "3"),
        ("60s", "5s", "12"),
    ):
        with pytest.raises(AssertionError, match="must exceed"):
            _assert_start_limit_reachable(interval, restart_sec, burst, source="<unreachable>")


def test_single_unit_operator_comment_check() -> None:
    for valid_comment in (
        "# Install only one unit (bridged or host).\n[Unit]\n",
        "# Do not install both netrecon-mcp units on the same host.\n[Unit]\n",
        "# Mutually exclusive profiles: only one Quadlet unit should be enabled.\n[Unit]\n",
    ):
        _assert_single_unit_operator_comment(valid_comment, source="<comment-valid>")

    with pytest.raises(AssertionError, match="DEP-A-01"):
        _assert_single_unit_operator_comment(
            "# Default bridged profile.\n[Unit]\n", source="<miss>"
        )


@pytest.mark.parametrize(
    "bad_secret_line",
    [
        "Secret=netrecon_token,type=mount,target=/run/secrets/netrecon_token,"
        "uid=10001,gid=10001,mode=0400",
        "Secret=netrecon_token,type=mount,target=/run/netrecon/token,uid=10001,gid=10001,mode=0400",
        "Secret=netrecon_token,type=mount,target=/run,uid=10001,gid=10001,mode=0400",
        "Secret=netrecon_token,type=mount,target=/etc/../run/secrets/netrecon_token,"
        "uid=10001,gid=10001,mode=0400",
        "Secret=netrecon_token,type=mount,uid=10001,gid=10001,mode=0400",
    ],
)
def test_quadlet_validator_rejects_readonly_with_run_secret_target(bad_secret_line: str) -> None:
    """DEP-B-01 negative self-test: ReadOnly=true with Secret target under /run must fail."""
    mutated = _minimal_valid_quadlet_text() + f"\n[Container]\n{bad_secret_line}\n"
    parsed = _parse_quadlet_text(mutated)
    with pytest.raises(AssertionError, match="DEP-B-01"):
        _validate_quadlet_security_invariants(parsed, source="<readonly-run-secret>")


@pytest.mark.parametrize(
    ("secret_target", "env_token_file"),
    [
        ("/etc/netrecon/token", "/run/secrets/netrecon_token"),
        ("/etc/netrecon/token", "/etc/netrecon/other_token"),
        ("/etc/netrecon/alt_token", "/etc/netrecon/token"),
    ],
)
def test_quadlet_validator_rejects_mismatched_secret_target_and_token_file(
    secret_target: str,
    env_token_file: str,
) -> None:
    """DEP-B-01 negative self-test: mismatched Secret target vs MCP_TOKEN_FILE must fail."""
    mutated = (
        _minimal_valid_quadlet_text()
        + "\n[Container]\n"
        + f"Secret=netrecon_token,type=mount,target={secret_target},uid=10001,gid=10001,mode=0400\n"
        + f"Environment=MCP_TOKEN_FILE={env_token_file}\n"
    )
    parsed = _parse_quadlet_text(mutated)
    with pytest.raises(AssertionError, match="DEP-B-01"):
        _validate_quadlet_security_invariants(parsed, source="<mismatch-token-file>")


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
