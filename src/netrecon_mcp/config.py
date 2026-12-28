"""Configuration loading and validation."""
import ipaddress
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from .targets import (
    TargetDeniedError,
    TargetValidationError,
    check_ip_allowed,
    validate_hostname,
    validate_ip_literal,
)

ENTRA_ISSUER_HOSTS: frozenset[str] = frozenset(
    {
        "login.microsoftonline.com",
        "sts.windows.net",
        "login.microsoftonline.us",
        "login.chinacloudapi.cn",
        "login.microsoftonline.de",
    }
)
_ENTRA_HOST_SUFFIXES: tuple[str, ...] = (
    ".microsoftonline.com",
    ".windows.net",
    ".microsoftonline.us",
    ".chinacloudapi.cn",
    ".microsoftonline.de",
)
_DISALLOWED_ENTRA_TENANTS: frozenset[str] = frozenset(
    {"common", "organizations", "consumers", "tenants"}
)
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_DIGITS_RE = re.compile(r"^[0-9]+$")
_SCOPE_RE = re.compile(r"^[\x21\x23-\x5b\x5d-\x7e]{1,256}$")
_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_TOKEN_ID_RE = re.compile(r"^[\x21-\x7e]{1,512}$")
_CLIENT_ID_RE = re.compile(r"^[\x21-\x7e]{1,256}$")
_PCT_ESCAPE_RE = re.compile(r"^%[0-9A-Fa-f]{2}$")


class ConfigError(ValueError):
    pass


def _authority(value: str) -> bool:
    if not value or value != value.lower() or "*" in value:
        return False
    if any(ord(c) <= 32 or ord(c) >= 127 for c in value):
        return False
    try:
        if value.startswith("["):
            end = value.find("]")
            if end == -1:
                return False
            host = value[1:end]
            rest = value[end + 1:]
            if rest:
                if not rest.startswith(":"):
                    return False
                port_str = rest[1:]
                if not _PORT_RE.fullmatch(port_str) or not 1 <= int(port_str) <= 65535:
                    return False
            ip = validate_ip_literal(host)
            return isinstance(ip, ipaddress.IPv6Address)
        if "[" in value or "]" in value or value.count(":") > 1:
            return False
        if ":" in value:
            host, port_str = value.split(":", 1)
            if not _PORT_RE.fullmatch(port_str) or not 1 <= int(port_str) <= 65535:
                return False
        else:
            host = value
        try:
            ip = validate_ip_literal(host)
            if not isinstance(ip, ipaddress.IPv4Address):
                return False
        except TargetValidationError:
            validate_hostname(host)
        return True
    except (ValueError, TargetValidationError):
        return False


def _is_entra_host(hostname: str) -> bool:
    host = hostname.lower()
    return host in ENTRA_ISSUER_HOSTS or any(host.endswith(suffix) for suffix in _ENTRA_HOST_SUFFIXES)


def validate_https_origin(origin: str) -> str:
    """Validate strict https://<host>[:<port>] with no path, query, userinfo, or fragment."""
    if not isinstance(origin, str) or not origin.startswith("https://"):
        raise ValueError("Origin must use https://")
    if any(ord(c) <= 32 or ord(c) >= 127 for c in origin):
        raise ValueError("Invalid characters in origin")
    if "?" in origin or "#" in origin or "\\" in origin:
        raise ValueError("Origin must not include query, fragment, or backslash")
    parsed = urlsplit(origin)
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or not _authority(parsed.netloc)
        or parsed.path
        or parsed.query
        or parsed.fragment
        or origin != f"https://{parsed.netloc}"
    ):
        raise ValueError("Invalid HTTPS origin")
    return origin


def validate_https_issuer(issuer: str) -> str:
    """Validate strict HTTPS OAuth/OIDC issuer URL with no query, fragment, or userinfo."""
    if not isinstance(issuer, str) or not issuer.startswith("https://") or len(issuer) > 2048:
        raise ValueError("Issuer must be a bounded https:// URL")
    if any(ord(c) <= 32 or ord(c) >= 127 for c in issuer):
        raise ValueError("Invalid characters in issuer")
    if "?" in issuer or "#" in issuer or "\\" in issuer:
        raise ValueError("Issuer must not include query, fragment, or backslash")
    parsed = urlsplit(issuer)
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or not _authority(parsed.netloc)
        or parsed.query
        or parsed.fragment
        or issuer != f"https://{parsed.netloc}{parsed.path}"
    ):
        raise ValueError("Invalid HTTPS issuer")
    if parsed.path:
        if "//" in parsed.path:
            raise ValueError("Issuer path must not contain empty segments")
        segments = parsed.path.split("/")
        if any(seg in (".", "..") for seg in segments):
            raise ValueError("Issuer path must not contain dot segments")
        if "%" in parsed.path:
            pos = 0
            while True:
                idx = parsed.path.find("%", pos)
                if idx == -1:
                    break
                escape = parsed.path[idx:idx + 3]
                if not _PCT_ESCAPE_RE.fullmatch(escape):
                    raise ValueError("Malformed percent encoding in issuer")
                byte_val = int(escape[1:], 16)
                if byte_val <= 32 or byte_val >= 127:
                    raise ValueError("Control character percent encoding in issuer")
                pos = idx + 3
    hostname = (parsed.hostname or "").lower()
    if not hostname or hostname == "localhost" or hostname.endswith(".localhost"):
        raise ValueError("Localhost issuer is not allowed")
    try:
        ip = validate_ip_literal(hostname)
    except TargetValidationError:
        pass
    else:
        try:
            check_ip_allowed(ip)
        except TargetDeniedError as exc:
            raise ValueError("Issuer IP address is self-protected") from exc
    return issuer


def extract_entra_tenant_id(issuer: str) -> str | None:
    """Return the tenant ID embedded in a Microsoft Entra issuer URL, or None if non-Entra."""
    parsed = urlsplit(issuer)
    hostname = (parsed.hostname or "").lower()
    if not _is_entra_host(hostname):
        return None
    segments = [seg for seg in parsed.path.split("/") if seg]
    if not segments:
        raise ValueError("Entra issuer must include a tenant ID path segment")
    if hostname == "sts.windows.net" or hostname.endswith(".windows.net"):
        if len(segments) != 1:
            raise ValueError("Invalid sts.windows.net issuer path")
    else:
        if len(segments) == 2 and segments[1] != "v2.0":
            raise ValueError("Invalid Entra issuer path")
        if len(segments) > 2:
            raise ValueError("Invalid Entra issuer path")
    tid = segments[0]
    if (
        tid.lower() in _DISALLOWED_ENTRA_TENANTS
        or not _TENANT_ID_RE.fullmatch(tid)
    ):
        raise ValueError("Invalid Entra tenant ID in issuer")
    return tid



def extract_entra_authorization_server_tenant_id(url: str) -> str | None:
    """Return the tenant embedded in an Entra authorization server URL."""
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower()
    if not _is_entra_host(hostname):
        return None
    segments = [seg for seg in parsed.path.split("/") if seg]
    if hostname == "sts.windows.net" or hostname.endswith(".windows.net"):
        valid = len(segments) == 1
    else:
        valid = (
            len(segments) == 1
            or (len(segments) == 2 and segments[1] == "v2.0")
            or (len(segments) == 3 and segments[1] == "oauth21"
                and re.fullmatch(r"[0-9]{4}-[0-9]{2}", segments[2]) is not None)
        )
    if not valid:
        raise ValueError("Invalid Entra authorization server path")
    tid = segments[0]
    if tid.lower() in _DISALLOWED_ENTRA_TENANTS or not _TENANT_ID_RE.fullmatch(tid):
        raise ValueError("Invalid Entra tenant ID in authorization server")
    return tid


def _parse_csv(raw: str) -> tuple[str, ...]:
    if not raw:
        return ()
    entries = tuple(part.strip(" ") for part in raw.split(","))
    if any(not entry for entry in entries):
        raise ValueError("Empty entry in comma-separated list")
    if len(set(entries)) != len(entries):
        raise ValueError("Duplicate entry in comma-separated list")
    return entries


def _parse_network_list(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    entries = _parse_csv(raw)
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    seen: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    for entry in entries:
        if not entry.isascii() or any(c in entry for c in "%[]") or any(ord(c) <= 32 or ord(c) >= 127 for c in entry):
            raise ValueError("Invalid network entry")
        if "/" in entry:
            addr_part, prefix_part = entry.split("/", 1)
            validate_ip_literal(addr_part)
            if not _DIGITS_RE.fullmatch(prefix_part):
                raise ValueError("Invalid CIDR prefix")
            net = ipaddress.ip_network(entry, strict=True)
        else:
            ip = validate_ip_literal(entry)
            net = ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}", strict=True)
        if net in seen:
            raise ValueError("Duplicate network entry")
        seen.add(net)
        networks.append(net)
    return tuple(networks)


@dataclass(frozen=True)
class Config:
    transport: str = "streamable-http"
    bind_host: str = "127.0.0.1"
    bind_port: int = 8080
    allowed_hosts: tuple[str, ...] = ("127.0.0.1:8080", "localhost:8080")
    allowed_origins: tuple[str, ...] = ()
    allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    whois_server: str | None = None
    oauth_issuers: tuple[str, ...] = ()
    oauth_audiences: tuple[str, ...] = ()
    oauth_required_scopes: tuple[str, ...] = ()
    oauth_allowed_tenant_ids: tuple[str, ...] = ()
    oauth_allowed_client_ids: tuple[str, ...] = ()
    public_origin: str | None = None
    trusted_proxies: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()

    max_concurrent_tools: int = 8
    max_per_tool: int = 4
    max_concurrent_requests: int = 32
    global_rate_per_min: int = 300
    identity_rate_per_min: int = 30
    discovery_rate_per_min: int = 60
    failed_auth_per_min: int = 20
    oauth_authorization_servers: tuple[str, ...] = ()

    @property
    def dns_pool_size(self) -> int:
        return min(32, max(8, self.max_concurrent_tools))

    @property
    def uvicorn_limit_concurrency(self) -> int:
        return min(256, max(64, 2 * self.max_concurrent_requests))

    @property
    def oauth_enabled(self) -> bool:
        return bool(self.oauth_issuers)

    def __post_init__(self) -> None:
        try:
            _validate_config(self)
        except ConfigError:
            raise
        except (ValueError, TypeError) as exc:
            raise ConfigError("Invalid configuration") from exc


def _validate_config(config: Config) -> None:
    limits = {
        "max_concurrent_tools": 32, "max_per_tool": 16, "max_concurrent_requests": 128,
        "global_rate_per_min": 1200, "identity_rate_per_min": 300,
        "discovery_rate_per_min": 600, "failed_auth_per_min": 120,
    }
    for name, maximum in limits.items():
        value = getattr(config, name)
        if type(value) is not int or not 1 <= value <= maximum:
            raise ConfigError(f"Invalid {name}")
    if (config.max_per_tool > config.max_concurrent_tools
            or config.identity_rate_per_min > config.global_rate_per_min):
        raise ConfigError("Invalid configuration limits")
    if config.transport not in ("stdio", "streamable-http"):
        raise ValueError("Invalid transport")
    validate_ip_literal(config.bind_host)
    if isinstance(config.bind_port, bool) or not isinstance(config.bind_port, int) or not 1 <= config.bind_port <= 65535:
        raise ValueError("Invalid bind port")
    if not config.allowed_hosts or len(set(config.allowed_hosts)) != len(config.allowed_hosts):
        raise ValueError("Invalid allowed hosts")
    if not all(isinstance(h, str) and _authority(h) for h in config.allowed_hosts):
        raise ValueError("Invalid allowed host entry")
    if len(set(config.allowed_origins)) != len(config.allowed_origins):
        raise ValueError("Duplicate allowed origins")
    for origin in config.allowed_origins:
        if (
            not isinstance(origin, str)
            or not origin.startswith(("http://", "https://"))
            or any(ord(c) <= 32 or ord(c) >= 127 for c in origin)
        ):
            raise ValueError("Invalid allowed origin")
        parsed = urlsplit(origin)
        if (
            parsed.scheme not in ("http", "https")
            or parsed.username is not None
            or parsed.password is not None
            or "@" in parsed.netloc
            or not _authority(parsed.netloc)
            or parsed.path
            or parsed.query
            or parsed.fragment
            or origin != f"{parsed.scheme}://{parsed.netloc}"
        ):
            raise ValueError("Invalid allowed origin")
    for net_list in (config.allowed_cidrs, config.trusted_proxies):
        if len(set(net_list)) != len(net_list):
            raise ValueError("Duplicate network entry")
        for net in net_list:
            if not isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                raise TypeError("Invalid network type")
    if config.whois_server is not None:
        validate_hostname(config.whois_server)
    if config.public_origin is not None:
        validate_https_origin(config.public_origin)

    # Validate OAuth tuples individually for duplicates and allowlist formats.
    if len(set(config.oauth_issuers)) != len(config.oauth_issuers):
        raise ValueError("Duplicate OAuth issuers")
    for issuer in config.oauth_issuers:
        validate_https_issuer(issuer)

    servers = config.oauth_authorization_servers
    if not isinstance(servers, tuple) or any(not isinstance(url, str) for url in servers):
        raise ValueError("Invalid OAuth authorization servers")
    if len(set(servers)) != len(servers):
        raise ValueError("Duplicate OAuth authorization servers")
    for url in servers:
        validate_https_issuer(url)

    if len(set(config.oauth_audiences)) != len(config.oauth_audiences):
        raise ValueError("Duplicate OAuth audiences")
    for aud in config.oauth_audiences:
        if not isinstance(aud, str) or not _TOKEN_ID_RE.fullmatch(aud):
            raise ValueError("Invalid OAuth audience")

    if len(set(config.oauth_required_scopes)) != len(config.oauth_required_scopes):
        raise ValueError("Duplicate OAuth scopes")
    for scope in config.oauth_required_scopes:
        if not isinstance(scope, str) or not _SCOPE_RE.fullmatch(scope):
            raise ValueError("Invalid OAuth scope")

    if len(set(config.oauth_allowed_tenant_ids)) != len(config.oauth_allowed_tenant_ids):
        raise ValueError("Duplicate OAuth tenant IDs")
    for tid in config.oauth_allowed_tenant_ids:
        if (
            not isinstance(tid, str)
            or tid.lower() in _DISALLOWED_ENTRA_TENANTS
            or not _TENANT_ID_RE.fullmatch(tid)
        ):
            raise ValueError("Invalid OAuth tenant ID")

    if len(set(config.oauth_allowed_client_ids)) != len(config.oauth_allowed_client_ids):
        raise ValueError("Duplicate OAuth client IDs")
    for cid in config.oauth_allowed_client_ids:
        if not isinstance(cid, str) or not _CLIENT_ID_RE.fullmatch(cid):
            raise ValueError("Invalid OAuth client ID")

    # Fail-closed OAuth completeness & ambiguity checks.
    if config.oauth_enabled:
        if not config.oauth_audiences:
            raise ConfigError("Incomplete OAuth configuration: MCP_OAUTH_AUDIENCES is required")
        if not config.oauth_required_scopes:
            raise ConfigError(
                "Incomplete OAuth configuration: MCP_OAUTH_REQUIRED_SCOPES is required"
            )
        if config.public_origin is None:
            raise ConfigError("Incomplete OAuth configuration: MCP_PUBLIC_ORIGIN is required")
        for issuer in config.oauth_issuers:
            entra_tid = extract_entra_tenant_id(issuer)
            if entra_tid is not None:
                if not config.oauth_allowed_tenant_ids:
                    raise ConfigError(
                        "Incomplete OAuth configuration: Entra issuer requires MCP_OAUTH_ALLOWED_TENANT_IDS"
                    )
                if entra_tid not in config.oauth_allowed_tenant_ids:
                    raise ConfigError(
                        "Invalid OAuth configuration: Entra issuer tenant ID not in MCP_OAUTH_ALLOWED_TENANT_IDS"
                    )
        issuer_tenants = {extract_entra_tenant_id(issuer) for issuer in config.oauth_issuers}
        for url in servers:
            tenant = extract_entra_authorization_server_tenant_id(url)
            if tenant is not None and (
                tenant not in config.oauth_allowed_tenant_ids or tenant not in issuer_tenants
            ):
                raise ValueError("Invalid Entra authorization server tenant ID")
    else:
        if (
            config.oauth_authorization_servers
            or config.oauth_audiences
            or config.oauth_required_scopes
            or config.oauth_allowed_tenant_ids
            or config.oauth_allowed_client_ids
        ):
            raise ConfigError("Incomplete OAuth configuration: MCP_OAUTH_ISSUERS is required")


def load_config(environ: Mapping[str, str] | None = None) -> Config:
    env = os.environ if environ is None else environ
    if "MCP_TOKEN_FILE" in env:
        raise ConfigError(
            "MCP_TOKEN_FILE is unsupported; HTTP transport requires OAuth 2.0 configuration"
        )
    try:
        transport = env.get("MCP_TRANSPORT", "streamable-http")
        if transport not in ("stdio", "streamable-http"):
            raise ValueError
        host = env.get("MCP_BIND_HOST", "127.0.0.1")
        validate_ip_literal(host)
        port_str = env.get("MCP_BIND_PORT", "8080")
        if not _DIGITS_RE.fullmatch(port_str):
            raise ValueError
        port = int(port_str)
        if not 1 <= port <= 65535:
            raise ValueError

        hosts_raw = env.get("MCP_ALLOWED_HOSTS", "127.0.0.1:8080,localhost:8080")
        hosts = tuple(x.lower() for x in _parse_csv(hosts_raw))
        if not hosts or not all(_authority(x) for x in hosts):
            raise ValueError

        origins_raw = env.get("MCP_ALLOWED_ORIGINS", "")
        origins = _parse_csv(origins_raw) if origins_raw else ()

        cidrs_raw = env.get("MCP_ALLOWED_CIDRS", "")
        cidrs = _parse_network_list(cidrs_raw) if cidrs_raw else ()

        proxies_raw = env.get("MCP_TRUSTED_PROXIES", "")
        trusted_proxies = _parse_network_list(proxies_raw) if proxies_raw else ()

        whois = env.get("MCP_WHOIS_SERVER")
        if whois is not None:
            whois = validate_hostname(whois)

        oauth_issuers_raw = env.get("MCP_OAUTH_ISSUERS", "")
        oauth_issuers = _parse_csv(oauth_issuers_raw) if oauth_issuers_raw else ()

        servers_raw = env.get("MCP_OAUTH_AUTHORIZATION_SERVERS", "")
        oauth_authorization_servers = _parse_csv(servers_raw) if servers_raw else ()

        oauth_audiences_raw = env.get("MCP_OAUTH_AUDIENCES", "")
        oauth_audiences = _parse_csv(oauth_audiences_raw) if oauth_audiences_raw else ()

        oauth_scopes_raw = env.get("MCP_OAUTH_REQUIRED_SCOPES", "")
        oauth_required_scopes = _parse_csv(oauth_scopes_raw) if oauth_scopes_raw else ()

        oauth_tenants_raw = env.get("MCP_OAUTH_ALLOWED_TENANT_IDS", "")
        oauth_allowed_tenant_ids = _parse_csv(oauth_tenants_raw) if oauth_tenants_raw else ()

        oauth_clients_raw = env.get("MCP_OAUTH_ALLOWED_CLIENT_IDS", "")
        oauth_allowed_client_ids = _parse_csv(oauth_clients_raw) if oauth_clients_raw else ()

        public_origin_raw = env.get("MCP_PUBLIC_ORIGIN")
        if public_origin_raw == "":
            raise ValueError
        public_origin = public_origin_raw

        limit_defaults = {
            "max_concurrent_tools": (8, 32), "max_per_tool": (4, 16),
            "max_concurrent_requests": (32, 128), "global_rate_per_min": (300, 1200),
            "identity_rate_per_min": (30, 300), "discovery_rate_per_min": (60, 600),
            "failed_auth_per_min": (20, 120),
        }
        limits = {}
        for name, (default, maximum) in limit_defaults.items():
            raw = env.get("MCP_" + name.upper(), str(default))
            if not isinstance(raw, str) or not _DIGITS_RE.fullmatch(raw):
                raise ConfigError(f"Invalid {name}")
            value = int(raw)
            if not 1 <= value <= maximum:
                raise ConfigError(f"Invalid {name}")
            limits[name] = value

        return Config(
            **limits,
            transport=transport,
            bind_host=host,
            bind_port=port,
            allowed_hosts=hosts,
            allowed_origins=origins,
            allowed_cidrs=cidrs,
            whois_server=whois,
            oauth_issuers=oauth_issuers,
            oauth_authorization_servers=oauth_authorization_servers,
            oauth_audiences=oauth_audiences,
            oauth_required_scopes=oauth_required_scopes,
            oauth_allowed_tenant_ids=oauth_allowed_tenant_ids,
            oauth_allowed_client_ids=oauth_allowed_client_ids,
            public_origin=public_origin,
            trusted_proxies=trusted_proxies,
        )
    except ConfigError:
        raise
    except (ValueError, TypeError) as exc:
        raise ConfigError("Invalid configuration") from exc
