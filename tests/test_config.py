"""Configuration loading and validation tests (V-14, V-15)."""

from __future__ import annotations

import ipaddress
import secrets

import pytest
from oauth_helpers import (
    AUDIENCE,
    ISSUER_GENERIC,
    PUBLIC_ORIGIN,
    REQUIRED_SCOPE,
    make_oauth_env,
)

from netrecon_mcp.config import Config, ConfigError, _authority, load_config


def test_load_config_stdio_defaults() -> None:
    cfg = load_config({"MCP_TRANSPORT": "stdio"})
    assert isinstance(cfg, Config)
    assert cfg.transport == "stdio"
    assert cfg.bind_host == "127.0.0.1"
    assert cfg.bind_port == 8080
    assert cfg.allowed_hosts == ("127.0.0.1:8080", "localhost:8080")
    assert cfg.allowed_origins == ()
    assert cfg.allowed_cidrs == ()
    assert cfg.whois_server is None
    assert cfg.oauth_enabled is False
    assert cfg.oauth_issuers == ()
    assert cfg.oauth_audiences == ()
    assert cfg.oauth_required_scopes == ()
    assert cfg.oauth_allowed_tenant_ids == ()
    assert cfg.oauth_allowed_client_ids == ()
    assert cfg.public_origin is None
    assert cfg.trusted_proxies == ()


def test_load_config_http_defaults_and_complete_oauth() -> None:
    default_cfg = load_config({})
    assert default_cfg.transport == "streamable-http"
    assert default_cfg.oauth_enabled is False

    http_cfg = load_config({"MCP_TRANSPORT": "streamable-http"})
    assert http_cfg.transport == "streamable-http"
    assert http_cfg.oauth_enabled is False

    cfg = load_config(make_oauth_env())
    assert cfg.transport == "streamable-http"
    assert cfg.oauth_enabled is True
    assert cfg.oauth_issuers == (ISSUER_GENERIC,)
    assert cfg.oauth_audiences == (AUDIENCE,)
    assert cfg.oauth_required_scopes == (REQUIRED_SCOPE,)
    assert cfg.public_origin == PUBLIC_ORIGIN


def test_load_config_valid_custom_values() -> None:
    cfg = load_config(
        make_oauth_env(
            allowed_hosts="MCP.Example.Internal:9443, 127.0.0.1:9443",
            allowed_origins="https://app.example.com, https://admin.example.com",
            extra={
                "MCP_TRANSPORT": "streamable-http",
                "MCP_BIND_HOST": "0.0.0.0",
                "MCP_BIND_PORT": "9443",
                "MCP_ALLOWED_CIDRS": "10.10.0.0/16, fd00:1234::/32",
                "MCP_WHOIS_SERVER": "whois.iana.org",
            },
        )
    )
    assert cfg.transport == "streamable-http"
    assert cfg.bind_host == "0.0.0.0"
    assert cfg.bind_port == 9443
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
    assert cfg.oauth_enabled is True

    with pytest.raises(AttributeError):
        cfg.bind_port = 8081  # type: ignore[misc]


def test_load_config_stdio_transport() -> None:
    cfg = load_config({"MCP_TRANSPORT": "stdio"})
    assert cfg.transport == "stdio"
    assert cfg.oauth_enabled is False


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
    cfg = load_config(make_oauth_env(extra={"MCP_BIND_HOST": bind_host}))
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
        load_config(make_oauth_env(extra={"MCP_BIND_HOST": bad_host}))


@pytest.mark.parametrize("bad_transport", ["sse", "http", "grpc", "websocket", "STDIO "])
def test_load_config_rejects_invalid_transport(bad_transport: str) -> None:
    with pytest.raises(ConfigError):
        load_config(make_oauth_env(extra={"MCP_TRANSPORT": bad_transport}))


@pytest.mark.parametrize("bad_port", ["0", "-1", "65536", "99999", "abc", "8080.0"])
def test_load_config_rejects_invalid_port(bad_port: str) -> None:
    with pytest.raises(ConfigError):
        load_config(make_oauth_env(extra={"MCP_BIND_PORT": bad_port}))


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
        load_config(make_oauth_env(allowed_hosts=bad_hosts))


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
        load_config(make_oauth_env(allowed_origins=bad_origins))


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
        load_config(make_oauth_env(extra={"MCP_ALLOWED_CIDRS": bad_cidrs}))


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
        load_config(make_oauth_env(extra={"MCP_WHOIS_SERVER": bad_whois}))


def test_load_config_never_accepts_env_var_token() -> None:
    """V-15: Static bearer tokens must never be loaded from environment variables."""
    fake_secret = secrets.token_urlsafe(32)
    env = make_oauth_env(
        extra={
            "MCP_TOKEN": fake_secret,
            "MCP_BEARER_TOKEN": fake_secret,
            "BEARER_TOKEN": fake_secret,
            "MCP_STATIC_TOKEN": fake_secret,
        }
    )
    cfg = load_config(env)
    assert not hasattr(cfg, "token")
    assert not hasattr(cfg, "bearer_token")
    assert fake_secret not in repr(cfg)


@pytest.mark.parametrize("value", ["/run/secrets/netrecon_mcp_bearer_token", "/tmp/tok", ""])
def test_load_config_rejects_unsupported_token_env(value: str) -> None:
    """AC11: MCP_TOKEN_FILE is unsupported and rejected explicitly."""
    with pytest.raises(ConfigError) as exc_info:
        load_config(make_oauth_env(extra={"MCP_TOKEN_FILE": value}))
    assert "MCP_TOKEN_FILE" in str(exc_info.value)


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
        load_config(make_oauth_env(allowed_hosts=bad_authority))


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
        load_config(make_oauth_env(allowed_origins=bad_origin))


def test_qa_k_m3_nr_k_m9_mcp_allowed_hosts_configurable_via_env() -> None:
    """QA-K-M3 / NR-K-M9 / T-AllowedHosts / SR-NET-02 / V-17: MCP_ALLOWED_HOSTS cleanly configures custom and loopback hosts."""
    cfg = load_config(
        {
            "MCP_ALLOWED_HOSTS": (
                "MCP.Corp.Example, mcp.corp.example:443, 127.0.0.1:8080, [::1]:8080"
            ),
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
        load_config(make_oauth_env(allowed_hosts=""))
    with pytest.raises(ConfigError):
        load_config(make_oauth_env(allowed_hosts="MCP.Corp.Example,mcp.corp.example"))


_LIMIT_CASES = [
    ("MCP_MAX_CONCURRENT_TOOLS", "max_concurrent_tools", 8, 32),
    ("MCP_MAX_PER_TOOL", "max_per_tool", 4, 16),
    ("MCP_MAX_CONCURRENT_REQUESTS", "max_concurrent_requests", 32, 128),
    ("MCP_GLOBAL_RATE_PER_MIN", "global_rate_per_min", 300, 1200),
    ("MCP_IDENTITY_RATE_PER_MIN", "identity_rate_per_min", 30, 300),
    ("MCP_DISCOVERY_RATE_PER_MIN", "discovery_rate_per_min", 60, 600),
    ("MCP_FAILED_AUTH_PER_MIN", "failed_auth_per_min", 20, 120),
]


@pytest.mark.parametrize("name,attribute,default,maximum", _LIMIT_CASES)
def test_limit_defaults_and_bounds(name: str, attribute: str, default: int, maximum: int) -> None:
    assert getattr(load_config({}), attribute) == default
    for value in (1, maximum):
        env = {"MCP_MAX_CONCURRENT_TOOLS": "32", "MCP_MAX_PER_TOOL": "1",
               "MCP_GLOBAL_RATE_PER_MIN": "1200", "MCP_IDENTITY_RATE_PER_MIN": "1"}
        env[name] = str(value)
        assert getattr(load_config(env), attribute) == value


@pytest.mark.parametrize("name,attribute,default,maximum", _LIMIT_CASES)
def test_limit_invalid_values(name: str, attribute: str, default: int, maximum: int) -> None:
    for value in ("", "abc", "1.5", "0", str(maximum + 1)):
        with pytest.raises(ConfigError):
            load_config({name: value})


@pytest.mark.parametrize("env", [
    {"MCP_MAX_CONCURRENT_TOOLS": "3", "MCP_MAX_PER_TOOL": "4"},
    {"MCP_GLOBAL_RATE_PER_MIN": "29", "MCP_IDENTITY_RATE_PER_MIN": "30"},
])
def test_limit_cross_constraints(env: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        load_config(env)


@pytest.mark.parametrize("tools,requests,dns,uvicorn", [(1, 1, 8, 64), (16, 40, 16, 80), (32, 128, 32, 256)])
def test_computed_resource_limits(tools: int, requests: int, dns: int, uvicorn: int) -> None:
    cfg = load_config({"MCP_MAX_CONCURRENT_TOOLS": str(tools), "MCP_MAX_PER_TOOL": "1",
                       "MCP_MAX_CONCURRENT_REQUESTS": str(requests)})
    assert cfg.dns_pool_size == dns
    assert cfg.uvicorn_limit_concurrency == uvicorn


def test_authorization_servers_defaults_and_order() -> None:
    assert load_config({}).oauth_authorization_servers == ()
    assert load_config({"MCP_OAUTH_AUTHORIZATION_SERVERS": ""}).oauth_authorization_servers == ()
    urls = "https://other.example/path/, https://another.example/"
    cfg = load_config(make_oauth_env(extra={"MCP_OAUTH_AUTHORIZATION_SERVERS": urls}))
    assert cfg.oauth_authorization_servers == (
        "https://other.example/path/", "https://another.example/"
    )


@pytest.mark.parametrize("suffix", ["", "/", "/v2.0", "/oauth21/2026-08", "/oauth21/2025-01"])
def test_authorization_server_entra_paths(suffix: str) -> None:
    tid = "11111111-2222-3333-4444-555555555555"
    url = f"https://login.microsoftonline.com/{tid}{suffix}"
    cfg = load_config(make_oauth_env(
        issuers=f"https://login.microsoftonline.com/{tid}/v2.0", tenants=tid,
        extra={"MCP_OAUTH_AUTHORIZATION_SERVERS": url},
    ))
    assert cfg.oauth_authorization_servers == (url,)


def test_authorization_server_entra_sts() -> None:
    tid = "11111111-2222-3333-4444-555555555555"
    url = f"https://sts.windows.net/{tid}/"
    cfg = load_config(make_oauth_env(
        issuers=f"https://login.microsoftonline.com/{tid}/v2.0", tenants=tid,
        extra={"MCP_OAUTH_AUTHORIZATION_SERVERS": url},
    ))
    assert cfg.oauth_authorization_servers == (url,)


@pytest.mark.parametrize("url", [
    "http://example.com", "https://user@example.com", "https://example.com/?x=1",
    "https://example.com/#x", "https://example.com/\\x", "https://example.com/\nx",
    "https://example.com/é", "https://example.com/a//b", "https://example.com/./b",
    "https://example.com/../b", "https://localhost/", "https://127.0.0.1/",
    "https://169.254.169.254/", "https://example.com,,https://other.example",
    "https://example.com,", "https://example.com,https://example.com",
])
def test_authorization_server_invalid_urls(url: str) -> None:
    with pytest.raises(ConfigError):
        load_config(make_oauth_env(extra={"MCP_OAUTH_AUTHORIZATION_SERVERS": url}))


@pytest.mark.parametrize("path", [
    "common", "Organizations", "CONSUMERS", "tenants", "{tid}/oauth2/v2.0",
    "{tid}/oauth21", "{tid}/oauth21/2026-8", "{tid}/oauth21/2026-08/extra",
])
def test_authorization_server_invalid_entra_paths(path: str) -> None:
    tid = "11111111-2222-3333-4444-555555555555"
    url = f"https://login.microsoftonline.com/{path.format(tid=tid)}"
    with pytest.raises(ConfigError):
        load_config(make_oauth_env(
            issuers=f"https://login.microsoftonline.com/{tid}/v2.0", tenants=tid,
            extra={"MCP_OAUTH_AUTHORIZATION_SERVERS": url},
        ))


def test_authorization_server_tenant_binding_and_issuer_restriction() -> None:
    tid = "11111111-2222-3333-4444-555555555555"
    other = "99999999-8888-7777-6666-555555555555"
    issuer = f"https://login.microsoftonline.com/{tid}/v2.0"
    url = f"https://login.microsoftonline.com/{other}/oauth21/2026-08"
    for tenants in (tid, f"{tid},{other}"):
        with pytest.raises(ConfigError):
            load_config(make_oauth_env(issuers=issuer, tenants=tenants,
                        extra={"MCP_OAUTH_AUTHORIZATION_SERVERS": url}))
    for invalid in (f"https://sts.windows.net/{tid}/oauth21/2026-08",):
        with pytest.raises(ConfigError):
            load_config(make_oauth_env(issuers=issuer, tenants=tid,
                        extra={"MCP_OAUTH_AUTHORIZATION_SERVERS": invalid}))
    same = f"https://login.microsoftonline.com/{tid}/oauth21/2026-08"
    with pytest.raises(ConfigError) as exc_info:
        load_config(make_oauth_env(issuers=same, tenants=tid))
    assert "Invalid Entra issuer path" in str(exc_info.value.__cause__)
    ok = load_config(make_oauth_env(
        issuers=issuer, tenants=tid, extra={"MCP_OAUTH_AUTHORIZATION_SERVERS": same}
    ))
    assert ok.oauth_authorization_servers == (same,)


@pytest.mark.parametrize("transport", ["stdio", "streamable-http"])
def test_authorization_server_requires_issuer(transport: str) -> None:
    with pytest.raises(ConfigError, match="MCP_OAUTH_ISSUERS is required"):
        load_config({"MCP_TRANSPORT": transport,
                     "MCP_OAUTH_AUTHORIZATION_SERVERS": "https://example.com"})
    with pytest.raises(ConfigError, match="MCP_OAUTH_ISSUERS is required"):
        Config(transport=transport, oauth_authorization_servers=("https://example.com",))


@pytest.mark.parametrize("scope", ['a"b', "a\\b", "a b", "a\rb", "a\nb"])
def test_hostile_scope_rejected(scope: str) -> None:
    with pytest.raises(ConfigError):
        load_config(make_oauth_env(scopes=scope))


@pytest.mark.parametrize("servers", [["https://example.com"], (123,), ("https://example.com",) * 2])
def test_authorization_servers_direct_type_and_duplicates(servers: object) -> None:
    with pytest.raises(ConfigError):
        Config(transport="stdio", oauth_authorization_servers=servers)
