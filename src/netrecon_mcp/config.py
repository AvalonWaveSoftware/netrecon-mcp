"""Configuration and secret loading."""
import hashlib
import ipaddress
import math
import os
import re
import stat
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from .targets import TargetValidationError, validate_hostname, validate_ip_literal


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    transport: str = "streamable-http"
    bind_host: str = "127.0.0.1"
    bind_port: int = 8080
    token_file: str = "/run/secrets/netrecon_token"
    allowed_hosts: tuple[str, ...] = ("127.0.0.1:8080", "localhost:8080")
    allowed_origins: tuple[str, ...] = ()
    allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    whois_server: str | None = None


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
                if not re.fullmatch(r"[1-9][0-9]{0,4}", port_str) or not 1 <= int(port_str) <= 65535:
                    return False
            ip = validate_ip_literal(host)
            return isinstance(ip, ipaddress.IPv6Address)
        if "[" in value or "]" in value or value.count(":") > 1:
            return False
        if ":" in value:
            host, port_str = value.split(":", 1)
            if not re.fullmatch(r"[1-9][0-9]{0,4}", port_str) or not 1 <= int(port_str) <= 65535:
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


def load_config(environ: Mapping[str, str] | None = None) -> Config:
    env = os.environ if environ is None else environ
    try:
        transport = env.get("MCP_TRANSPORT", "streamable-http")
        if transport not in ("stdio", "streamable-http"):
            raise ValueError
        host = env.get("MCP_BIND_HOST", "127.0.0.1")
        validate_ip_literal(host)
        port_str = env.get("MCP_BIND_PORT", "8080")
        if not re.fullmatch(r"[0-9]+", port_str):
            raise ValueError
        port = int(port_str)
        if not 1 <= port <= 65535:
            raise ValueError
        token_file = env.get("MCP_TOKEN_FILE", "/run/secrets/netrecon_token")
        if not token_file or "\x00" in token_file:
            raise ValueError
        hosts_raw = env.get("MCP_ALLOWED_HOSTS", "127.0.0.1:8080,localhost:8080")
        hosts = tuple(x.strip(" ").lower() for x in hosts_raw.split(","))
        if any(not x for x in hosts) or not all(_authority(x) for x in hosts):
            raise ValueError
        origins_raw = env.get("MCP_ALLOWED_ORIGINS", "")
        origins = tuple(x.strip(" ") for x in origins_raw.split(",")) if origins_raw else ()
        if any(not origin for origin in origins):
            raise ValueError
        for origin in origins:
            if (not origin.startswith(("http://", "https://"))
                    or any(ord(c) <= 32 or ord(c) >= 127 for c in origin)):
                raise ValueError
            parsed = urlsplit(origin)
            if (parsed.scheme not in ("http", "https") or not _authority(parsed.netloc)
                    or parsed.path or parsed.query or parsed.fragment
                    or origin != f"{parsed.scheme}://{parsed.netloc}"):
                raise ValueError
        cidrs_raw = env.get("MCP_ALLOWED_CIDRS", "")
        cidr_entries = tuple(x.strip() for x in cidrs_raw.split(",")) if cidrs_raw else ()
        if any(not x for x in cidr_entries):
            raise ValueError
        cidrs = tuple(ipaddress.ip_network(x, strict=True) for x in cidr_entries)
        whois = env.get("MCP_WHOIS_SERVER")
        if whois is not None:
            whois = validate_hostname(whois)
        return Config(transport, host, port, token_file, hosts, origins, cidrs, whois)
    except (ValueError, TypeError) as exc:
        raise ConfigError("Invalid configuration") from exc


def load_bearer_token_digest(path: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            st = os.fstat(fd)
            if st.st_uid != os.geteuid():
                raise ValueError
            if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077:
                raise ValueError
            chunks = bytearray()
            while len(chunks) < 1024:
                chunk = os.read(fd, 1024 - len(chunks))
                if not chunk:
                    break
                chunks.extend(chunk)
        finally:
            os.close(fd)
        token = bytes(chunks)
        if token.endswith(b"\r\n"):
            token = token[:-2]
        elif token.endswith(b"\n"):
            token = token[:-1]
        if (not 43 <= len(token) <= 512 or any(c < 33 or c > 126 for c in token)
                or len(set(token)) < 12):
            raise ValueError
        entropy = -sum((c / len(token)) * math.log2(c / len(token))
                       for c in Counter(token).values())
        if entropy < 3.0:
            raise ValueError
        return hashlib.sha256(token).digest()
    except (OSError, ValueError, TypeError) as exc:
        raise ConfigError("Unable to load bearer token") from exc
