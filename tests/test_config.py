"""Configuration and bearer-token loading tests (V-14, V-15)."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import secrets
import stat
from pathlib import Path

import pytest

from netrecon_mcp import config as config_mod
from netrecon_mcp.config import (
    DEFAULT_CONTAINER_TOKEN_FILE,
    DEFAULT_TOKEN_FILE,
    Config,
    ConfigError,
    _authority,
    load_bearer_token_digest,
    load_config,
    load_optional_bearer_token_digest,
)


def test_load_config_defaults() -> None:
    cfg = load_config({})
    assert isinstance(cfg, Config)
    assert cfg.transport == "streamable-http"
    assert cfg.bind_host == "127.0.0.1"
    assert cfg.bind_port == 8080
    assert cfg.token_file == "/run/secrets/netrecon_mcp_bearer_token"
    assert cfg.allowed_hosts == ("127.0.0.1:8080", "localhost:8080")
    assert cfg.allowed_origins == ()
    assert cfg.allowed_cidrs == ()
    assert cfg.whois_server is None
    assert cfg.static_token is None
    assert cfg.oauth_enabled is False
    assert cfg.oauth_issuers == ()
    assert cfg.oauth_audiences == ()
    assert cfg.oauth_required_scopes == ()
    assert cfg.oauth_allowed_tenant_ids == ()
    assert cfg.oauth_allowed_client_ids == ()
    assert cfg.public_origin is None
    assert cfg.trusted_proxies == ()


def test_load_config_valid_custom_values() -> None:
    cfg = load_config(
        {
            "MCP_TRANSPORT": "streamable-http",
            "MCP_BIND_HOST": "0.0.0.0",
            "MCP_BIND_PORT": "9443",
            "MCP_TOKEN_FILE": "/run/secrets/custom_token",
            "MCP_ALLOWED_HOSTS": "MCP.Example.Internal:9443, 127.0.0.1:9443",
            "MCP_ALLOWED_ORIGINS": "https://app.example.com, https://admin.example.com",
            "MCP_ALLOWED_CIDRS": "10.10.0.0/16, fd00:1234::/32",
            "MCP_WHOIS_SERVER": "whois.iana.org",
        }
    )
    assert cfg.transport == "streamable-http"
    assert cfg.bind_host == "0.0.0.0"
    assert cfg.bind_port == 9443
    assert cfg.token_file == "/run/secrets/custom_token"
    assert cfg.allowed_hosts == ("mcp.example.internal:9443", "127.0.0.1:9443")
    assert cfg.allowed_origins == (
        "https://app.example.com",
        "https://admin.example.com",
    )
    assert cfg.allowed_cidrs == (
        ipaddress.ip_network("10.10.0.0/16"),
        ipaddress.ip_network("fd00:1234::/32"),
    )
    assert cfg.whois_server == "whois.iana.org"

    with pytest.raises(AttributeError):
        cfg.bind_port = 8081  # type: ignore[misc]


def test_load_config_stdio_transport() -> None:
    cfg = load_config({"MCP_TRANSPORT": "stdio"})
    assert cfg.transport == "stdio"


@pytest.mark.parametrize(
    "bind_host",
    [
        "127.0.0.1",
        "0.0.0.0",
        "192.168.1.10",
        "10.0.0.5",
        "::1",
        "fd00::10",
        "fe80::1",
        "::",
    ],
)
def test_load_config_accepts_valid_bind_hosts(bind_host: str) -> None:
    cfg = load_config({"MCP_BIND_HOST": bind_host})
    assert cfg.bind_host == bind_host


@pytest.mark.parametrize(
    "bad_host",
    [
        "[::1]",
        "[fd00::10]",
        "fe80::1%eth0",
        "::1%lo",
        "192.168.1.0/24",
        "fd00::/64",
        "",
        " ",
        " 127.0.0.1",
        "127.0.0.1 ",
        "127.0.0.1\n",
        "*",
        "0.0.0.*",
        "127.0.0.1:8080",
        "[::1]:8080",
        "localhost:8080",
        "999.999.999.999",
        "0177.0.0.1",
        "0x7f000001",
        "127.1",
        "127.0.0.1.",
        "localhost",
        "example.com",
        "127.0.0.0x1",
        "93.184.0xd822",
    ],
)
def test_load_config_rejects_invalid_bind_host(bad_host: str) -> None:
    with pytest.raises(ConfigError):
        load_config({"MCP_BIND_HOST": bad_host})


@pytest.mark.parametrize("bad_transport", ["sse", "http", "grpc", "websocket", "STDIO "])
def test_load_config_rejects_invalid_transport(bad_transport: str) -> None:
    with pytest.raises(ConfigError):
        load_config({"MCP_TRANSPORT": bad_transport})


@pytest.mark.parametrize("bad_port", ["0", "-1", "65536", "99999", "abc", "8080.0"])
def test_load_config_rejects_invalid_port(bad_port: str) -> None:
    with pytest.raises(ConfigError):
        load_config({"MCP_BIND_PORT": bad_port})


@pytest.mark.parametrize(
    "bad_hosts",
    [
        "*",
        "*.example.com",
        "127.0.0.1:*",
        "127.0.0.1:8080,*",
    ],
)
def test_load_config_rejects_wildcard_allowed_hosts(bad_hosts: str) -> None:
    with pytest.raises(ConfigError):
        load_config({"MCP_ALLOWED_HOSTS": bad_hosts})


@pytest.mark.parametrize(
    "bad_origins",
    [
        "*",
        "https://*.example.com",
        "https://app.example.com,*",
    ],
)
def test_load_config_rejects_wildcard_allowed_origins(bad_origins: str) -> None:
    with pytest.raises(ConfigError):
        load_config({"MCP_ALLOWED_ORIGINS": bad_origins})


@pytest.mark.parametrize(
    "bad_cidrs",
    [
        "not-a-cidr",
        "999.0.0.1/24",
        "10.0.0.0/33",
        "fd00::/129",
    ],
)
def test_load_config_rejects_invalid_cidrs(bad_cidrs: str) -> None:
    with pytest.raises(ConfigError):
        load_config({"MCP_ALLOWED_CIDRS": bad_cidrs})


@pytest.mark.parametrize(
    "bad_whois",
    [
        "-h evil.example",
        "-whois.example.com",
        "whois.example.com;id",
        "bad host.example",
        "whois.example.com\n--help",
    ],
)
def test_load_config_rejects_invalid_whois_server(bad_whois: str) -> None:
    with pytest.raises(ConfigError):
        load_config({"MCP_WHOIS_SERVER": bad_whois})


def test_load_config_never_accepts_env_var_token(ephemeral_token: str) -> None:
    """V-15: Bearer tokens must never be loaded from environment variables."""
    env = {
        "MCP_TOKEN": ephemeral_token,
        "MCP_BEARER_TOKEN": ephemeral_token,
        "BEARER_TOKEN": ephemeral_token,
        "MCP_STATIC_TOKEN": ephemeral_token,
    }
    try:
        cfg = load_config(env)
    except ConfigError:
        return

    assert not hasattr(cfg, "token")
    assert not hasattr(cfg, "bearer_token")
    assert cfg.static_token is None
    assert cfg.token_file == "/run/secrets/netrecon_mcp_bearer_token"


def test_load_bearer_token_digest_valid_and_single_newline(
    tmp_path: Path, ephemeral_token: str
) -> None:
    expected = hashlib.sha256(ephemeral_token.encode("ascii")).digest()
    assert len(expected) == 32

    plain_path = tmp_path / "tok_plain"
    plain_path.write_text(ephemeral_token, encoding="ascii")
    os.chmod(plain_path, 0o600)
    assert load_bearer_token_digest(str(plain_path)) == expected

    lf_path = tmp_path / "tok_lf"
    lf_path.write_bytes(ephemeral_token.encode("ascii") + b"\n")
    os.chmod(lf_path, 0o600)
    assert load_bearer_token_digest(str(lf_path)) == expected

    crlf_path = tmp_path / "tok_crlf"
    crlf_path.write_bytes(ephemeral_token.encode("ascii") + b"\r\n")
    os.chmod(crlf_path, 0o400)
    assert load_bearer_token_digest(str(crlf_path)) == expected


def test_load_bearer_token_digest_rejects_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    with pytest.raises(ConfigError):
        load_bearer_token_digest(str(missing))


def test_load_bearer_token_digest_rejects_empty_file(tmp_path: Path) -> None:
    empty = tmp_path / "empty_tok"
    empty.write_bytes(b"")
    os.chmod(empty, 0o600)
    with pytest.raises(ConfigError):
        load_bearer_token_digest(str(empty))


def test_load_bearer_token_digest_rejects_short_token_without_leak(
    tmp_path: Path,
) -> None:
    short_tok = secrets.token_urlsafe(24)
    assert len(short_tok) < 43
    tok_path = tmp_path / "short_tok"
    tok_path.write_text(short_tok, encoding="ascii")
    os.chmod(tok_path, 0o600)

    with pytest.raises(ConfigError) as exc_info:
        load_bearer_token_digest(str(tok_path))
    assert short_tok not in str(exc_info.value)


def test_load_bearer_token_digest_rejects_overlong_token_without_leak(
    tmp_path: Path,
) -> None:
    long_tok = secrets.token_urlsafe(420)
    assert len(long_tok) > 512
    tok_path = tmp_path / "long_tok"
    tok_path.write_text(long_tok, encoding="ascii")
    os.chmod(tok_path, 0o600)

    with pytest.raises(ConfigError) as exc_info:
        load_bearer_token_digest(str(tok_path))
    assert long_tok[:32] not in str(exc_info.value)


@pytest.mark.parametrize("bad_mode", [0o640, 0o644, 0o604, 0o660])
def test_load_bearer_token_digest_rejects_group_or_world_permissions(
    tmp_path: Path, ephemeral_token: str, bad_mode: int
) -> None:
    """NR-M5: Token files with group/world permission bits (st_mode & 0o077 != 0) are rejected."""
    tok_path = tmp_path / f"perm_{bad_mode:o}"
    tok_path.write_text(ephemeral_token, encoding="ascii")
    os.chmod(tok_path, bad_mode)

    with pytest.raises(ConfigError) as exc_info:
        load_bearer_token_digest(str(tok_path))
    assert ephemeral_token[:16] not in str(exc_info.value)


@pytest.mark.parametrize("weak_token", ["A" * 43, "ab" * 22])
def test_load_bearer_token_digest_rejects_low_diversity_tokens(
    tmp_path: Path, weak_token: str
) -> None:
    """NR-L3: Low-diversity tokens like 'A'*43 and 'ab'*22 are rejected without leaking value."""
    tok_path = tmp_path / "weak_tok"
    tok_path.write_text(weak_token, encoding="ascii")
    os.chmod(tok_path, 0o600)

    with pytest.raises(ConfigError) as exc_info:
        load_bearer_token_digest(str(tok_path))
    assert weak_token[:16] not in str(exc_info.value)


def test_load_bearer_token_digest_rejects_low_shannon_entropy_token(
    tmp_path: Path,
) -> None:
    """NR-L3: Token with 12 distinct chars but Shannon entropy < 3.0 bits/byte is rejected."""
    low_entropy_token = "a" * 32 + "bcdefghijkl"
    assert len(low_entropy_token) == 43
    assert len(set(low_entropy_token)) == 12
    tok_path = tmp_path / "low_entropy_tok"
    tok_path.write_text(low_entropy_token, encoding="ascii")
    os.chmod(tok_path, 0o600)

    with pytest.raises(ConfigError) as exc_info:
        load_bearer_token_digest(str(tok_path))
    assert low_entropy_token[:16] not in str(exc_info.value)


def test_load_bearer_token_digest_rejects_wrong_owner_uid(
    tmp_path: Path,
    ephemeral_token: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NR-D4: Token files whose owner st_uid != os.geteuid() are rejected."""
    tok_path = tmp_path / "wrong_owner_tok"
    tok_path.write_text(ephemeral_token, encoding="ascii")
    os.chmod(tok_path, 0o600)

    real_fstat = os.fstat
    wrong_uid = os.geteuid() + 1

    def fake_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        return os.stat_result(
            (
                st.st_mode,
                st.st_ino,
                st.st_dev,
                st.st_nlink,
                wrong_uid,
                st.st_gid,
                st.st_size,
                st.st_atime,
                st.st_mtime,
                st.st_ctime,
            )
        )

    monkeypatch.setattr(os, "fstat", fake_fstat)

    with pytest.raises(ConfigError) as exc_info:
        load_bearer_token_digest(str(tok_path))
    assert ephemeral_token[:16] not in str(exc_info.value)


@pytest.mark.parametrize(
    "mutator",
    [
        lambda t: f" {t}",
        lambda t: f"{t[:20]} {t[20:]}",
        lambda t: f"{t[:20]}\t{t[20:]}",
        lambda t: f"{t}\n\n",
        lambda t: f"{t[:20]}\x00{t[20:]}",
        lambda t: f"{t[:20]}\x1b{t[20:]}",
    ],
)
def test_load_bearer_token_digest_rejects_whitespace_and_control_chars(
    tmp_path: Path, ephemeral_token: str, mutator: object
) -> None:
    bad_val = mutator(ephemeral_token)  # type: ignore[operator]
    tok_path = tmp_path / "bad_tok"
    tok_path.write_bytes(bad_val.encode("ascii"))
    os.chmod(tok_path, 0o600)

    with pytest.raises(ConfigError) as exc_info:
        load_bearer_token_digest(str(tok_path))
    assert ephemeral_token[:16] not in str(exc_info.value)


def test_load_bearer_token_digest_rejects_non_ascii(
    tmp_path: Path, ephemeral_token: str
) -> None:
    bad_bytes = (ephemeral_token[:20] + "é" + ephemeral_token[20:]).encode("utf-8")
    tok_path = tmp_path / "non_ascii_tok"
    tok_path.write_bytes(bad_bytes)
    os.chmod(tok_path, 0o600)

    with pytest.raises(ConfigError):
        load_bearer_token_digest(str(tok_path))


def test_load_bearer_token_digest_rejects_symlink(
    tmp_path: Path, ephemeral_token: str
) -> None:
    real_path = tmp_path / "real_tok"
    real_path.write_text(ephemeral_token, encoding="ascii")
    os.chmod(real_path, 0o600)
    link_path = tmp_path / "link_tok"
    link_path.symlink_to(real_path)

    with pytest.raises(ConfigError):
        load_bearer_token_digest(str(link_path))


def test_load_bearer_token_digest_rejects_fifo_nonblocking(tmp_path: Path) -> None:
    fifo_path = tmp_path / "tok_fifo"
    os.mkfifo(fifo_path)

    with pytest.raises(ConfigError):
        load_bearer_token_digest(str(fifo_path))


def test_load_bearer_token_digest_rejects_directory(tmp_path: Path) -> None:
    subdir = tmp_path / "tok_dir"
    subdir.mkdir()

    with pytest.raises(ConfigError):
        load_bearer_token_digest(str(subdir))


@pytest.mark.parametrize(
    "bad_authority",
    [
        "localhost\t:8080",
        "localhost\r:8080",
        "localhost\n:8080",
        "localhost:8080\r\n",
        "localhost :8080",
        "localhost:",
        "127.0.0.1:",
        "[::1]:",
        "localhost:08080",
        "127.0.0.1:080",
        "[::1]:08080",
        "localhost:0",
        "0177.0.0.1:8080",
        "0x7f000001:8080",
        "0x7f.0.0.1:8080",
        "127.0.0.0x1:8080",
        "93.184.0xd822:8080",
        "2130706433:8080",
        "127.1:8080",
    ],
)
def test_authority_rejects_controls_bad_ports_and_obfuscated_hosts(
    bad_authority: str,
) -> None:
    """M-04: _authority rejects control/whitespace chars, empty/leading-zero ports, and octal/hex/numeric hosts."""
    assert _authority(bad_authority) is False
    with pytest.raises(ConfigError):
        load_config({"MCP_ALLOWED_HOSTS": bad_authority})


@pytest.mark.parametrize(
    "bad_origin",
    [
        "HTTPS://app.example.com",
        "HTTP://app.example.com",
        "Http://app.example.com",
        "https://app.example.com\t",
        "https://app.example.com\r\n",
        "https://app.example.com:",
        "https://app.example.com:0443",
        "https://0177.0.0.1",
        "https://127.0.0.0x1",
    ],
)
def test_load_config_rejects_uppercase_scheme_and_malformed_origins(
    bad_origin: str,
) -> None:
    """M-04: MCP_ALLOWED_ORIGINS requires lowercase http:// or https:// and strict authority."""
    with pytest.raises(ConfigError):
        load_config({"MCP_ALLOWED_ORIGINS": bad_origin})


def test_qa_k_m3_nr_k_m9_load_optional_bearer_token_digest_oauth_only_and_fail_closed(
    tmp_path: Path,
    ephemeral_token: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """QA-K-M3 / NR-K-M9 / T-OAuth-OnlyStartup / SR-AUTH-01 / V-14, V-15: OAuth-only mode works without static secret while non-OAuth and custom paths fail closed."""
    oauth_env = {
        "MCP_OAUTH_ISSUERS": "https://idp.example.com/realms/main",
        "MCP_OAUTH_AUDIENCES": "https://mcp.example.com/mcp",
        "MCP_OAUTH_REQUIRED_SCOPES": "netrecon.execute",
        "MCP_PUBLIC_ORIGIN": "https://mcp.example.com",
    }

    # 1. OAuth configured + MCP_TOKEN_FILE unset -> OAuth-only (None)
    cfg_unset = load_config(oauth_env)
    assert cfg_unset.token_file is None
    assert cfg_unset.static_token is None
    assert load_optional_bearer_token_digest(cfg_unset) is None

    # 2. OAuth configured + MCP_TOKEN_FILE="" -> OAuth-only (None)
    cfg_empty = load_config({**oauth_env, "MCP_TOKEN_FILE": ""})
    assert cfg_empty.token_file is None
    assert load_optional_bearer_token_digest(cfg_empty) is None

    # 3. OAuth configured + default container token file missing -> OAuth-only (None)
    fake_default = tmp_path / "netrecon_mcp_bearer_token"
    monkeypatch.setattr(config_mod, "DEFAULT_CONTAINER_TOKEN_FILE", str(fake_default))
    cfg_default_missing = load_config({**oauth_env, "MCP_TOKEN_FILE": str(fake_default)})
    assert load_optional_bearer_token_digest(cfg_default_missing) is None

    # 4. OAuth configured + default container token file is 0-byte root:root mode 0444 placeholder -> OAuth-only (None)
    fake_default.write_bytes(b"")
    os.chmod(fake_default, 0o444)
    placeholder_ino = fake_default.stat().st_ino
    real_fstat = os.fstat

    def fake_placeholder_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        if st.st_ino != placeholder_ino:
            return st
        return os.stat_result(
            (
                stat.S_IFREG | 0o444,
                st.st_ino,
                st.st_dev,
                st.st_nlink,
                0,
                0,
                0,
                st.st_atime,
                st.st_mtime,
                st.st_ctime,
            )
        )

    monkeypatch.setattr(os, "fstat", fake_placeholder_fstat)
    assert load_optional_bearer_token_digest(cfg_default_missing) is None

    # 5. OAuth NOT configured + default container token file is 0-byte placeholder -> MUST fail closed!
    cfg_no_oauth_placeholder = load_config({"MCP_TOKEN_FILE": str(fake_default)})
    with pytest.raises(ConfigError):
        load_optional_bearer_token_digest(cfg_no_oauth_placeholder)

    # Restore real fstat for remaining checks.
    monkeypatch.setattr(os, "fstat", real_fstat)

    # 6. OAuth configured + explicit custom missing path -> MUST fail closed!
    custom_missing = tmp_path / "custom_secret_missing"
    cfg_custom = load_config({**oauth_env, "MCP_TOKEN_FILE": str(custom_missing)})
    with pytest.raises(ConfigError):
        load_optional_bearer_token_digest(cfg_custom)

    # 7. OAuth configured + default container token file populated with valid secret -> dual mode digest!
    os.chmod(fake_default, 0o600)
    fake_default.write_text(ephemeral_token, encoding="ascii")
    os.chmod(fake_default, 0o400)
    expected_digest = hashlib.sha256(ephemeral_token.encode("ascii")).digest()
    assert load_optional_bearer_token_digest(cfg_default_missing) == expected_digest
    assert DEFAULT_CONTAINER_TOKEN_FILE == "/run/secrets/netrecon_mcp_bearer_token"


def test_qa_k_m3_nr_k_m9_mcp_allowed_hosts_configurable_via_env() -> None:
    """QA-K-M3 / NR-K-M9 / T-AllowedHosts / SR-NET-02 / V-17: MCP_ALLOWED_HOSTS cleanly configures custom and loopback hosts."""
    cfg = load_config(
        {
            "MCP_ALLOWED_HOSTS": "MCP.Corp.Example, mcp.corp.example:443, 127.0.0.1:8080, [::1]:8080",
            "MCP_OAUTH_ISSUERS": "https://idp.example.com/realms/main",
            "MCP_OAUTH_AUDIENCES": "https://mcp.corp.example/mcp",
            "MCP_OAUTH_REQUIRED_SCOPES": "netrecon.execute",
            "MCP_PUBLIC_ORIGIN": "https://mcp.corp.example",
        }
    )
    assert cfg.allowed_hosts == (
        "mcp.corp.example",
        "mcp.corp.example:443",
        "127.0.0.1:8080",
        "[::1]:8080",
    )

    with pytest.raises(ConfigError):
        load_config({"MCP_ALLOWED_HOSTS": ""})
    with pytest.raises(ConfigError):
        load_config({"MCP_ALLOWED_HOSTS": "MCP.Corp.Example,mcp.corp.example"})


def test_mcp_token_file_default_matches_container_and_quadlet() -> None:
    """MCP_TOKEN_FILE default / T-M-CFG-01 / SR-AUTH-01 / V-14: Default token path aligns with Containerfile and Quadlets."""
    expected = "/run/secrets/netrecon_mcp_bearer_token"
    assert DEFAULT_TOKEN_FILE == expected
    assert DEFAULT_CONTAINER_TOKEN_FILE == expected
    assert Config().token_file == expected
    assert load_config({}).token_file == expected
    assert (
        load_config(
            {
                "MCP_OAUTH_ISSUERS": "https://idp.example.com/realms/main",
                "MCP_OAUTH_AUDIENCES": "https://mcp.example.com/mcp",
                "MCP_OAUTH_REQUIRED_SCOPES": "netrecon.execute",
                "MCP_PUBLIC_ORIGIN": "https://mcp.example.com",
            }
        ).token_file
        is None
    )
