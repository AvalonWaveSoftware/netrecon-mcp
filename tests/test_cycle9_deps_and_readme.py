"""Cycle 9 Chunk 3 contract tests for README secret mount, cryptography dep, and rc1 version."""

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

EXPECTED_SECRET_TARGET = "/run/secrets/netrecon_mcp_bearer_token"
EXPECTED_PYPROJECT_VERSION = "0.1.0rc1"
EXPECTED_OCI_VERSION = "0.1.0-rc.1"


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


def _parse_podman_secret_arg(secret_arg: str) -> tuple[str, dict[str, str]]:
    parts = [part.strip() for part in secret_arg.split(",") if part.strip()]
    assert parts, f"Empty --secret argument: {secret_arg!r}"
    secret_name = parts[0]
    opts: dict[str, str] = {}
    for item in parts[1:]:
        opt_key, sep, opt_val = item.partition("=")
        assert sep == "=", f"Malformed --secret option {item!r} in {secret_arg!r}"
        assert opt_key not in opts, f"Duplicate --secret option {opt_key!r} in {secret_arg!r}"
        opts[opt_key] = opt_val
    return secret_name, opts


def _validate_podman_run_secret_contract(command_block: str) -> None:
    """Validate QA-I-M2 invariants on a `podman run` command."""
    tokens = shlex.split(_join_line_continuations(command_block))
    assert tokens[:2] == ["podman", "run"], f"Expected podman run command, got {tokens[:2]!r}"

    is_readonly = "--read-only" in tokens or "--read-only=true" in tokens
    assert is_readonly, "Streamable HTTP podman run example must include --read-only"

    secret_args: list[str] = []
    env_map: dict[str, str] = {}

    idx = 2
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--secret":
            assert idx + 1 < len(tokens), "Dangling --secret flag without value"
            secret_args.append(tokens[idx + 1])
            idx += 2
            continue
        if tok.startswith("--secret="):
            secret_args.append(tok.removeprefix("--secret="))
            idx += 1
            continue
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

    assert len(secret_args) == 1, f"Expected exactly one --secret flag, got {secret_args!r}"
    secret_name, opts = _parse_podman_secret_arg(secret_args[0])
    assert secret_name == "netrecon_mcp_bearer_token", (
        f"Expected secret name 'netrecon_mcp_bearer_token', got {secret_name!r}"
    )

    target = opts.get("target")
    assert target is not None, (
        "QA-K-B2: explicit target= required"
    )
    expected_opts = {
        "type": "mount",
        "target": EXPECTED_SECRET_TARGET,
        "mode": "0400",
        "uid": "10001",
        "gid": "10001",
    }
    assert opts == expected_opts, (
        f"QA-I-M2: Expected --secret options {expected_opts!r}, got {opts!r}"
    )

    token_file = env_map.get("MCP_TOKEN_FILE")
    assert token_file == EXPECTED_SECRET_TARGET, (
        f"QA-I-M2: Expected -e MCP_TOKEN_FILE={EXPECTED_SECRET_TARGET!r}, got {token_file!r}"
    )
    assert token_file == target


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
# QA-I-M2: README.md Streamable HTTP podman run command
# ---------------------------------------------------------------------------


def test_readme_streamable_http_podman_run_uses_bearer_secret() -> None:
    """QA-K-B2 / NR-L-L3 / J9-I1 / T-M-DOC-01 / SR-DOC-01 / V-DOC: README podman run mounts netrecon_mcp_bearer_token and sets MCP_TOKEN_FILE."""
    assert README_FILE.is_file(), "README.md must exist at repository root"
    readme_text = README_FILE.read_text(encoding="utf-8")
    podman_cmd = _extract_streamable_http_podman_run(readme_text)

    assert "netrecon_token" not in readme_text, (
        "NR-L-L3 / J9-I1: README.md must standardize all secret references to netrecon_mcp_bearer_token"
    )
    assert (
        "--secret netrecon_mcp_bearer_token,type=mount,target=/run/secrets/netrecon_mcp_bearer_token,"
        "mode=0400,uid=10001,gid=10001"
    ) in podman_cmd
    assert "-e MCP_TOKEN_FILE=/run/secrets/netrecon_mcp_bearer_token" in podman_cmd

    _validate_podman_run_secret_contract(podman_cmd)


@pytest.mark.parametrize(
    ("secret_flag", "env_flag", "expected_error"),
    [
        (
            (
                "--secret netrecon_token,type=mount,target=/run/secrets/netrecon_mcp_bearer_token,"
                "mode=0400,uid=10001,gid=10001"
            ),
            "-e MCP_TOKEN_FILE=/run/secrets/netrecon_mcp_bearer_token",
            "Expected secret name 'netrecon_mcp_bearer_token'",
        ),
        (
            (
                "--secret netrecon_mcp_bearer_token,type=mount,target=/run/secrets/netrecon_token,"
                "mode=0400,uid=10001,gid=10001"
            ),
            "-e MCP_TOKEN_FILE=/run/secrets/netrecon_token",
            "Expected --secret options",
        ),
        (
            (
                "--secret netrecon_mcp_bearer_token,type=mount,target=/etc/../run/secrets/netrecon_token,"
                "mode=0400,uid=10001,gid=10001"
            ),
            "-e MCP_TOKEN_FILE=/etc/netrecon/token",
            "Expected --secret options",
        ),
        (
            "--secret netrecon_mcp_bearer_token,type=mount,mode=0400,uid=10001,gid=10001",
            "-e MCP_TOKEN_FILE=/etc/netrecon/token",
            "explicit target= required",
        ),
        (
            (
                "--secret netrecon_mcp_bearer_token,type=mount,target=/run/secrets/netrecon_mcp_bearer_token,"
                "mode=0400,uid=10001,gid=10001"
            ),
            "",
            "Expected -e MCP_TOKEN_FILE=",
        ),
        (
            (
                "--secret netrecon_mcp_bearer_token,type=mount,target=/run/secrets/netrecon_mcp_bearer_token,"
                "mode=0400,uid=10001,gid=10001"
            ),
            "-e MCP_TOKEN_FILE=/run/secrets/netrecon_token",
            "Expected -e MCP_TOKEN_FILE=",
        ),
    ],
)
def test_podman_run_validator_rejects_bad_secret_or_token_env(
    secret_flag: str,
    env_flag: str,
    expected_error: str,
) -> None:
    """QA-I-M2 negative self-test: reject incorrect mounts or missing/mismatched MCP_TOKEN_FILE."""
    cmd = (
        "podman run -d --read-only --user 10001:10001 \\\n"
        f"  {secret_flag} \\\n"
        f"  {env_flag} \\\n"
        "  localhost/netrecon-mcp:0.1.0\n"
    )
    with pytest.raises(AssertionError, match=expected_error):
        _validate_podman_run_secret_contract(cmd)


# ---------------------------------------------------------------------------
# QA-I-L3: Explicit cryptography dependency in Containerfile and pyproject.toml
# ---------------------------------------------------------------------------


def test_containerfile_explicitly_installs_python3_cryptography() -> None:
    """QA-I-L3: Containerfile explicitly installs python3-cryptography via dnf install."""
    assert CONTAINERFILE.is_file(), "Containerfile must exist at repository root"
    content = CONTAINERFILE.read_text(encoding="utf-8")
    packages = _extract_dnf_install_packages(content)

    assert "python3-mcp" in packages, "Containerfile dnf install must include python3-mcp"
    assert "python3-cryptography" in packages, (
        "QA-I-L3: Containerfile dnf install must explicitly list python3-cryptography"
    )
    assert packages.count("python3-cryptography") == 1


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
    """Steering Item #1: pyproject.toml is 0.1.0rc1 and OCI image version is 0.1.0-rc.1."""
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


def test_nr_l_l3_readme_rpm_list_error_codes_and_secret_name_standardization() -> None:
    """NR-L-L3 / QA-K-M4 / NR-K-L3 / J9-I1 / MCP_TOKEN_FILE default / T-M-DOC-02 / SR-DOC-01 / V-DOC: Verify README RPM list, schema error codes, and secret naming."""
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

    error_line = lines[27]
    for code in ERROR_CODES:
        assert f"`{code}`" in error_line, f"README error-code line missing `{code}`"
    assert "collapse DNS resolution failures to `TARGET_DENIED` (`NR-K-L7`)" in error_line

    assert "netrecon_token" not in readme_text
    assert "podman secret create netrecon_mcp_bearer_token -" in readme_text
    assert "podman secret rm netrecon_mcp_bearer_token" in readme_text
    assert "| `MCP_TOKEN_FILE` | `/run/secrets/netrecon_mcp_bearer_token` |" in readme_text
