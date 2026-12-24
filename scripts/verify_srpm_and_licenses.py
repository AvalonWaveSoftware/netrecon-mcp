#!/usr/bin/env python3
"""Verify NPSL §3 Fedora SRPM consistency and THIRD-PARTY-LICENSES accuracy.

Standalone Python 3 standard-library verification tool and importable library for
netrecon-mcp release and compliance checks.

Security controls:
- Input validation (SI-10 / CWE-20 / CWE-345): strict SRPM/NEVRA format
  validation, fail-closed SPDX expression parsing/validation (CWE-755), and
  exact verbatim distribution notice and RPM inventory checks.
- Safe file operations (CWE-59 / CWE-732): rejects leaf symlinks and non-regular
  files via O_NOFOLLOW + fstat before reading or hashing.
- Safe subprocess execution: invokes /usr/bin/rpm with fixed argv (no shell=True),
  minimal sanitized environment, and bounded timeout.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

MAX_TEXT_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB bound for manifest/license text files
MAX_SRPM_BYTES = 100 * 1024 * 1024  # 100 MiB bound for SRPM snapshot copies
HASH_CHUNK_BYTES = 65536
RPM_BIN = Path("/usr/bin/rpm")
RPMKEYS_BIN = Path("/usr/bin/rpmkeys")
DEFAULT_GPG_KEY = Path("/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-44-primary")
FEDORA_44_PRIMARY_FINGERPRINT = "36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6"
RPM_QUERY_TIMEOUT_SECONDS = 30

# Strict allowlists for RPM NVR / SRPM filename components (Rule 1 / SI-10).
SRPM_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~^-]*\.src\.rpm$")
NVR_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~^-]*$")
NVR_VER_REL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~^]*$")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

MAX_SPDX_PAREN_DEPTH = 32
_SPDX_IDENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:-]*")
SPDX_LICENSE_REF_RE = re.compile(
    r"^(?:DocumentRef-[A-Za-z0-9][A-Za-z0-9.-]*:)?LicenseRef-[A-Za-z0-9][A-Za-z0-9.-]*$"
)

# Explicit mapping for known legacy/non-canonical Fedora RPM license or exception
# tokens to canonical SPDX identifiers (CWE-20 / CWE-755: unmapped legacy tokens
# fail closed with ValueError rather than passing through silently).
NON_SPDX_TOKEN_MAP: dict[str, str] = {
    "LGPLv2+": "LGPL-2.0-or-later",
    "ClassPath-exception-2.0": "Classpath-exception-2.0",
}

# Documented non-license RPM database metadata token excluded ONLY on standalone
# gpg-pubkey pseudo-package rows (sourcerpm == "(none)", license == "pubkey").
IGNORED_NON_LICENSE_TOKENS: frozenset[str] = frozenset({"pubkey"})

# Canonical SPDX exception identifiers permitted ONLY on the right-hand side of
# a "<LicenseID> WITH <ExceptionID>" compound term (never standalone).
KNOWN_SPDX_EXCEPTIONS: frozenset[str] = frozenset(
    {
        "Autoconf-exception-2.0",
        "Autoconf-exception-3.0",
        "Autoconf-exception-generic-3.0",
        "Bison-exception-2.2",
        "Classpath-exception-2.0",
        "Font-exception-2.0",
        "GCC-exception-2.0",
        "GCC-exception-3.1",
        "GNU-compiler-exception",
        "LLVM-Exception",
        "LLVM-exception",
        "Libtool-exception",
        "Swift-exception",
        "Texinfo-exception",
    }
)

# Allowlisted canonical SPDX license identifiers accepted without mapping.
# Unknown or unmapped legacy RPM tokens fail closed with ValueError (CWE-20/755).
ALLOWED_SPDX_LICENSE_IDS: frozenset[str] = frozenset(
    {
        "0BSD",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "AMD-newlib",
        "Apache-1.1",
        "Apache-2.0",
        "Artistic-2.0",
        "BSD-1-Clause",
        "BSD-2-Clause",
        "BSD-2-Clause-Darwin",
        "BSD-2-Clause-FreeBSD",
        "BSD-2-Clause-Views",
        "BSD-2-Clause-first-lines",
        "BSD-3-Clause",
        "BSD-3-Clause-Clear",
        "BSD-4-Clause",
        "BSD-4-Clause-UC",
        "BSD-Attribution-HPND-disclaimer",
        "BSD-Source-Code",
        "BSL-1.0",
        "Brian-Gladman-2-Clause",
        "CC-BY-4.0",
        "CC-BY-SA-4.0",
        "CC-PDDC",
        "CC0-1.0",
        "CDDL-1.0",
        "CMU-Mach",
        "CMU-Mach-nodoc",
        "EPL-1.0",
        "EPL-2.0",
        "FSFAP",
        "FSFUL",
        "FSFULLR",
        "FSFULLRWD",
        "GFDL-1.1-only",
        "GFDL-1.1-or-later",
        "GFDL-1.2-only",
        "GFDL-1.2-or-later",
        "GFDL-1.3-invariants-or-later",
        "GFDL-1.3-no-invariants-or-later",
        "GFDL-1.3-only",
        "GFDL-1.3-or-later",
        "GPL-1.0-only",
        "GPL-1.0-or-later",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "HP-1986",
        "HPND",
        "HPND-Intel",
        "HPND-Markus-Kuhn",
        "HPND-SMC",
        "HPND-export-US",
        "HPND-export-US-acknowledgement",
        "HPND-export-US-modify",
        "HPND-export2-US",
        "HPND-merchantability-variant",
        "ISC",
        "ISC-Veillard",
        "Inner-Net-2.0",
        "LGPL-2.0-only",
        "LGPL-2.0-or-later",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "Linux-man-pages-copyleft-2-para",
        "MIT",
        "MIT-0",
        "MIT-CMU",
        "MIT-Modern-Variant",
        "MIT-open-group",
        "MPL-1.1",
        "MPL-2.0",
        "Martin-Birgmeier",
        "NTP",
        "OAR",
        "OLDAP-2.8",
        "OPUBL-1.0",
        "OpenSSL",
        "OpenVision",
        "PSF-2.0",
        "PostgreSQL",
        "Python-2.0",
        "Python-2.0.1",
        "SISSL",
        "SMLNJ",
        "SunPro",
        "Unicode-3.0",
        "Unicode-DFS-2016",
        "Unlicense",
        "Vim",
        "W3C",
        "X11",
        "ZPL-2.1",
        "Zlib",
        "blessing",
        "curl",
        "dtoa",
    }
)


@dataclass(frozen=True)
class ManifestRow:
    """One parsed row from 3-column rpm-manifest.txt (NEVRA, SOURCERPM, LICENSE)."""

    nevra: str
    sourcerpm: str
    license_expr: str


def _read_regular_text_file(path: Path, *, label: str) -> str:
    """Read a UTF-8 regular file safely without following a leaf symlink (CWE-59)."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink: {path}")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"Unable to open {label} at {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file: {path}")
        if st.st_size > MAX_TEXT_FILE_BYTES:
            raise ValueError(
                f"{label} exceeds maximum allowed size ({MAX_TEXT_FILE_BYTES} bytes): {path}"
            )
        handle = os.fdopen(fd, "rb")
        fd = -1
        with handle:
            raw = handle.read(MAX_TEXT_FILE_BYTES + 1)
    finally:
        if fd != -1:
            os.close(fd)

    if len(raw) > MAX_TEXT_FILE_BYTES:
        raise ValueError(
            f"{label} exceeds maximum allowed size ({MAX_TEXT_FILE_BYTES} bytes): {path}"
        )
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} is not valid UTF-8: {path}: {exc}") from exc


def _sha256_regular_file(path: Path, *, label: str) -> str:
    """Compute SHA-256 of a non-empty regular file without following a leaf symlink."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink: {path}")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"Unable to open {label} at {path}: {exc}") from exc

    hasher = hashlib.sha256()
    total_bytes = 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file: {path}")
        handle = os.fdopen(fd, "rb")
        fd = -1
        with handle:
            while True:
                chunk = handle.read(HASH_CHUNK_BYTES)
                if not chunk:
                    break
                total_bytes += len(chunk)
                hasher.update(chunk)
    finally:
        if fd != -1:
            os.close(fd)

    if total_bytes == 0:
        raise ValueError(f"{label} must not be empty: {path}")
    return hasher.hexdigest()


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _split_paragraphs(text: str) -> list[str]:
    """Split text into blank-line-separated paragraphs preserving exact line text."""
    paragraphs: list[str] = []
    current: list[str] = []
    for line in _normalize_newlines(text).split("\n"):
        if line.strip() == "":
            if current:
                paragraphs.append("\n".join(current))
                current = []
        else:
            current.append(line)
    if current:
        paragraphs.append("\n".join(current))
    return paragraphs


def parse_rpm_manifest(manifest_path: Path) -> list[ManifestRow]:
    """Parse 3-column rpm-manifest.txt (NEVRA\\tSOURCERPM\\tLICENSE)."""
    manifest_path = Path(manifest_path)
    text = _read_regular_text_file(manifest_path, label="rpm-manifest")
    lines = _normalize_newlines(text).splitlines()
    if not lines:
        raise ValueError(f"rpm-manifest is empty: {manifest_path}")

    rows: list[ManifestRow] = []
    seen_nevras: set[str] = set()
    for lineno, line in enumerate(lines, start=1):
        if not line:
            raise ValueError(f"{manifest_path}:{lineno}: unexpected blank line in rpm-manifest")
        parts = line.split("\t")
        if len(parts) != 3:
            raise ValueError(
                f"{manifest_path}:{lineno}: expected 3 tab-separated columns "
                f"(NEVRA, SOURCERPM, LICENSE), got {len(parts)}"
            )
        nevra, sourcerpm, license_expr = parts
        if not nevra or not sourcerpm or not license_expr:
            raise ValueError(f"{manifest_path}:{lineno}: empty column in rpm-manifest row")
        if (
            CONTROL_CHAR_RE.search(nevra)
            or CONTROL_CHAR_RE.search(sourcerpm)
            or CONTROL_CHAR_RE.search(license_expr)
        ):
            raise ValueError(
                f"{manifest_path}:{lineno}: control character found in rpm-manifest row"
            )
        if nevra in seen_nevras:
            raise ValueError(f"{manifest_path}:{lineno}: duplicate NEVRA entry {nevra!r}")
        seen_nevras.add(nevra)
        rows.append(ManifestRow(nevra=nevra, sourcerpm=sourcerpm, license_expr=license_expr))
    return rows


def _is_valid_spdx_license_id(token: str) -> bool:
    """Return True if token is an allowlisted canonical SPDX license ID or LicenseRef."""
    return token in ALLOWED_SPDX_LICENSE_IDS or bool(SPDX_LICENSE_REF_RE.fullmatch(token))


def _tokenize_spdx_expression(expr: str) -> list[tuple[str, str]]:
    """Tokenize an SPDX expression, failing closed on control or unexpected characters."""
    if not isinstance(expr, str) or not expr or not expr.strip():
        raise ValueError("SPDX license expression must be a non-empty string")
    if CONTROL_CHAR_RE.search(expr):
        raise ValueError(f"Control character found in SPDX license expression: {expr!r}")

    tokens: list[tuple[str, str]] = []
    pos = 0
    length = len(expr)
    while pos < length:
        ch = expr[pos]
        if ch == " ":
            pos += 1
            continue
        if ch == "(":
            tokens.append(("LPAREN", "("))
            pos += 1
            continue
        if ch == ")":
            tokens.append(("RPAREN", ")"))
            pos += 1
            continue
        match = _SPDX_IDENT_RE.match(expr, pos)
        if match is None:
            raise ValueError(
                f"Unexpected character {ch!r} at offset {pos} in SPDX expression: {expr!r}"
            )
        value = match.group(0)
        if value in {"AND", "OR", "WITH"}:
            tokens.append((value, value))
        else:
            tokens.append(("ID", value))
        pos = match.end()

    if not tokens:
        raise ValueError("SPDX license expression contains no tokens")
    return tokens


@dataclass(frozen=True)
class _SpdxLicense:
    """Atomic SPDX license expression: '<LicenseID>' or '<LicenseID> WITH <ExceptionID>'."""

    license_id: str
    exception_id: str | None = None


@dataclass(frozen=True)
class _SpdxAnd:
    """SPDX conjunction ('A AND B')."""

    children: tuple[_SpdxNode, ...]


@dataclass(frozen=True)
class _SpdxOr:
    """SPDX disjunction ('A OR B')."""

    children: tuple[_SpdxNode, ...]


_SpdxNode = _SpdxLicense | _SpdxAnd | _SpdxOr


def _parse_spdx_ast(
    expr: str, *, allow_manifest_normalization: bool
) -> _SpdxNode:
    """Parse and validate an SPDX expression into an AST.

    Enforces fail-closed SPDX 2.x grammar (parentheses > WITH > AND > OR,
    balanced parentheses up to MAX_SPDX_PAREN_DEPTH). Never drops non-license
    tokens (such as 'pubkey') and never splits WITH into standalone exceptions.
    """
    tokens = _tokenize_spdx_expression(expr)
    index = 0

    def peek() -> tuple[str, str] | None:
        return tokens[index] if index < len(tokens) else None

    def consume(expected_kind: str) -> str:
        nonlocal index
        tok = peek()
        if tok is None or tok[0] != expected_kind:
            got = tok[1] if tok is not None else "end of expression"
            raise ValueError(
                f"Expected {expected_kind} in SPDX expression {expr!r}, got {got!r}"
            )
        index += 1
        return tok[1]

    def parse_or(depth: int) -> _SpdxNode:
        nonlocal index
        branches: list[_SpdxNode] = [parse_and(depth)]
        while (tok := peek()) is not None and tok[0] == "OR":
            index += 1
            branches.append(parse_and(depth))
        if len(branches) == 1:
            return branches[0]
        return _SpdxOr(tuple(branches))

    def parse_and(depth: int) -> _SpdxNode:
        nonlocal index
        conjuncts: list[_SpdxNode] = [parse_atom(depth)]
        while (tok := peek()) is not None and tok[0] == "AND":
            index += 1
            conjuncts.append(parse_atom(depth))
        if len(conjuncts) == 1:
            return conjuncts[0]
        return _SpdxAnd(tuple(conjuncts))

    def parse_atom(depth: int) -> _SpdxNode:
        nonlocal index
        tok = peek()
        if tok is None:
            raise ValueError(f"Unexpected end of SPDX expression: {expr!r}")
        if tok[0] == "LPAREN":
            if depth >= MAX_SPDX_PAREN_DEPTH:
                raise ValueError(
                    f"SPDX expression exceeds maximum nesting depth ({MAX_SPDX_PAREN_DEPTH})"
                )
            index += 1
            node = parse_or(depth + 1)
            consume("RPAREN")
            return node
        if tok[0] != "ID":
            raise ValueError(f"Unexpected token {tok[1]!r} in SPDX expression: {expr!r}")

        raw_license = consume("ID")
        if (next_tok := peek()) is not None and next_tok[0] == "WITH":
            index += 1
            raw_exception = consume("ID")
            if allow_manifest_normalization:
                norm_license = NON_SPDX_TOKEN_MAP.get(raw_license, raw_license)
                norm_exception = NON_SPDX_TOKEN_MAP.get(raw_exception, raw_exception)
            else:
                norm_license = raw_license
                norm_exception = raw_exception

            if norm_license in KNOWN_SPDX_EXCEPTIONS:
                raise ValueError(
                    f"SPDX exception cannot appear on left side of WITH: {raw_license!r}"
                )
            if not _is_valid_spdx_license_id(norm_license):
                raise ValueError(
                    f"Unknown or non-SPDX license token before WITH: {raw_license!r}"
                )
            if norm_exception not in KNOWN_SPDX_EXCEPTIONS:
                raise ValueError(
                    f"Unknown or non-SPDX exception token after WITH: {raw_exception!r}"
                )
            return _SpdxLicense(license_id=norm_license, exception_id=norm_exception)

        norm_license = (
            NON_SPDX_TOKEN_MAP.get(raw_license, raw_license)
            if allow_manifest_normalization
            else raw_license
        )
        if norm_license in KNOWN_SPDX_EXCEPTIONS:
            raise ValueError(
                f"Standalone SPDX exception without a license: {raw_license!r}"
            )
        if not _is_valid_spdx_license_id(norm_license):
            raise ValueError(f"Unknown or non-SPDX license token: {raw_license!r}")
        return _SpdxLicense(license_id=norm_license)

    root = parse_or(0)
    if index != len(tokens):
        raise ValueError(
            f"Unexpected trailing token {tokens[index][1]!r} in SPDX expression: {expr!r}"
        )
    return root


def _split_top_level_and(node: _SpdxNode) -> list[_SpdxNode]:
    """Split a top-level SPDX AND tree into its conjuncts while preserving OR nodes."""
    if isinstance(node, _SpdxAnd):
        conjuncts: list[_SpdxNode] = []
        for child in node.children:
            conjuncts.extend(_split_top_level_and(child))
        return conjuncts
    return [node]


def _format_spdx_node(node: _SpdxNode, *, parent_op: str | None = None) -> str:
    """Format a validated SPDX AST node unambiguously.

    Parenthesizes AND nodes inside OR for clarity and wraps OR nodes inside AND
    or as top-level conjuncts so precedence is unambiguous when joined with AND.
    """
    if isinstance(node, _SpdxLicense):
        if node.exception_id is not None:
            return f"{node.license_id} WITH {node.exception_id}"
        return node.license_id
    if isinstance(node, _SpdxAnd):
        rendered = " AND ".join(
            _format_spdx_node(child, parent_op="AND") for child in node.children
        )
        return f"({rendered})" if parent_op == "OR" else rendered
    rendered = " OR ".join(
        _format_spdx_node(child, parent_op="OR") for child in node.children
    )
    return f"({rendered})" if parent_op in {"AND", "TOP_CONJUNCT"} else rendered


def _canonicalize_spdx_node(node: _SpdxNode) -> _SpdxNode:
    """Deterministically flatten, deduplicate, and sort an SPDX AST node."""
    if isinstance(node, _SpdxLicense):
        return node
    if isinstance(node, _SpdxAnd):
        flattened_and: list[_SpdxNode] = []
        for child in node.children:
            canon = _canonicalize_spdx_node(child)
            if isinstance(canon, _SpdxAnd):
                flattened_and.extend(canon.children)
            else:
                flattened_and.append(canon)
        unique_and: dict[str, _SpdxNode] = {}
        for child in flattened_and:
            unique_and[_format_spdx_node(child, parent_op="AND")] = child
        ordered_and = tuple(unique_and[key] for key in sorted(unique_and))
        if len(ordered_and) == 1:
            return ordered_and[0]
        return _SpdxAnd(ordered_and)

    flattened_or: list[_SpdxNode] = []
    for child in node.children:
        canon = _canonicalize_spdx_node(child)
        if isinstance(canon, _SpdxOr):
            flattened_or.extend(canon.children)
        else:
            flattened_or.append(canon)
    unique_or: dict[str, _SpdxNode] = {}
    for child in flattened_or:
        unique_or[_format_spdx_node(child, parent_op="OR")] = child
    ordered_or = tuple(unique_or[key] for key in sorted(unique_or))
    if len(ordered_or) == 1:
        return ordered_or[0]
    return _SpdxOr(ordered_or)


def _is_gpg_pubkey_pseudo_package(row: ManifestRow) -> bool:
    """Return True only for a standalone gpg-pubkey RPM pseudo-package row."""
    return (
        row.nevra.startswith("gpg-pubkey-")
        and row.sourcerpm == "(none)"
        and row.license_expr.strip() in IGNORED_NON_LICENSE_TOKENS
    )


def validate_oci_licenses_expression(expr: str) -> list[str]:
    """Validate an OCI org.opencontainers.image.licenses SPDX expression.

    Parses and validates the full SPDX grammar (AND, OR, WITH, parentheses),
    rejecting standalone SPDX exceptions, non-license metadata tokens (e.g.
    pubkey), unnormalized legacy tokens, unknown non-SPDX identifiers,
    unbalanced/empty parentheses, and malformed operator sequences. Returns
    the top-level AND conjunct strings in expression order.
    """
    ast = _parse_spdx_ast(expr, allow_manifest_normalization=False)
    conjuncts = _split_top_level_and(ast)
    return [_format_spdx_node(conjunct, parent_op="TOP_CONJUNCT") for conjunct in conjuncts]


def extract_spdx_licenses_from_manifest(manifest_path: Path) -> list[str]:
    """Return sorted unique canonical SPDX top-level AND conjuncts, including BSD-3-Clause.

    Each conjunct is a canonicalized "<LicenseID>", "<LicenseID> WITH <ExceptionID>",
    or parenthesized OR expression "(X OR Y)" preserving SPDX disjunction and WITH
    structure without flattening OR into AND. Known legacy tokens are normalized via
    NON_SPDX_TOKEN_MAP; standalone gpg-pubkey pseudo-package rows with sourcerpm
    "(none)" and license in IGNORED_NON_LICENSE_TOKENS are skipped, while any other
    occurrence of "pubkey" or unknown/malformed expressions fails closed with ValueError.
    """
    conjuncts: set[str] = {"BSD-3-Clause"}
    for row in parse_rpm_manifest(manifest_path):
        if _is_gpg_pubkey_pseudo_package(row):
            continue
        try:
            ast = _parse_spdx_ast(row.license_expr, allow_manifest_normalization=True)
        except ValueError as exc:
            raise ValueError(
                f"Invalid SPDX license expression for {row.nevra}: {exc}"
            ) from exc
        canonical_ast = _canonicalize_spdx_node(ast)
        for conjunct in _split_top_level_and(canonical_ast):
            conjuncts.add(_format_spdx_node(conjunct, parent_op="TOP_CONJUNCT"))
    return sorted(conjuncts)


def format_oci_licenses_label(manifest_path: Path) -> str:
    """Format the normalized manifest SPDX license inventory for the OCI label."""
    expr = " AND ".join(extract_spdx_licenses_from_manifest(manifest_path))
    validate_oci_licenses_expression(expr)
    return expr


def parse_srpm_nvr(srpm_filename: str) -> tuple[str, str, str]:
    """Validate an SRPM filename and return its (name, version, release) tuple."""
    if not isinstance(srpm_filename, str) or not srpm_filename:
        raise ValueError("SRPM filename must be a non-empty string")
    if (
        CONTROL_CHAR_RE.search(srpm_filename)
        or "/" in srpm_filename
        or "\\" in srpm_filename
        or ".." in srpm_filename
        or not SRPM_FILENAME_RE.fullmatch(srpm_filename)
    ):
        raise ValueError(f"Invalid SRPM filename: {srpm_filename!r}")

    stem = srpm_filename.removesuffix(".src.rpm")
    parts = stem.rsplit("-", 2)
    if len(parts) != 3:
        raise ValueError(f"Unable to parse NVR from SRPM filename: {srpm_filename!r}")
    name, version, release = parts
    if (
        not NVR_NAME_RE.fullmatch(name)
        or not NVR_VER_REL_RE.fullmatch(version)
        or not NVR_VER_REL_RE.fullmatch(release)
    ):
        raise ValueError(f"Invalid NVR components in SRPM filename: {srpm_filename!r}")
    return name, version, release


def verify_third_party_licenses(
    manifest_path: Path,
    third_party_path: Path,
    notice_path: Path,
    manifest_rows: list[ManifestRow] | None = None,
) -> list[str]:
    """Verify THIRD-PARTY-LICENSES against NOTICE and rpm-manifest.txt.

    Returns a list of error strings (empty list indicates all checks passed).
    """
    errors: list[str] = []
    if manifest_rows is None:
        manifest_rows = parse_rpm_manifest(Path(manifest_path))
    manifest_map = {row.nevra: row.license_expr for row in manifest_rows}

    notice_text = _read_regular_text_file(Path(notice_path), label="NOTICE")
    notice_paragraphs = _split_paragraphs(notice_text)
    if not notice_paragraphs:
        errors.append(f"NOTICE file contains no distribution notice paragraph: {notice_path}")
        expected_notice = ""
    else:
        expected_notice = notice_paragraphs[0]

    third_party_text = _read_regular_text_file(
        Path(third_party_path), label="THIRD-PARTY-LICENSES"
    )
    tp_lines = _normalize_newlines(third_party_text).splitlines()

    header_indices = [idx for idx, line in enumerate(tp_lines) if line == "NEVRA\tLICENSE"]
    if len(header_indices) == 0:
        errors.append("THIRD-PARTY-LICENSES is missing the 'NEVRA\\tLICENSE' table header.")
        header_section_text = third_party_text
        inventory_lines: list[tuple[int, str]] = []
    else:
        if len(header_indices) > 1:
            errors.append(
                f"THIRD-PARTY-LICENSES contains {len(header_indices)} 'NEVRA\\tLICENSE' headers "
                "(expected exactly 1)."
            )
        header_idx = header_indices[0]
        header_section_text = "\n".join(tp_lines[:header_idx])
        inventory_lines = [
            (lineno, line)
            for lineno, line in enumerate(tp_lines[header_idx + 1 :], start=header_idx + 2)
        ]

    if expected_notice:
        header_paragraphs = _split_paragraphs(header_section_text)
        if expected_notice not in header_paragraphs:
            errors.append(
                "THIRD-PARTY-LICENSES does not contain the exact verbatim distribution notice "
                "paragraph from NOTICE."
            )

    if len(header_indices) == 1:
        third_party_map: dict[str, str] = {}
        for lineno, line in inventory_lines:
            if not line:
                errors.append(
                    f"THIRD-PARTY-LICENSES:{lineno}: unexpected blank line in RPM inventory."
                )
                continue
            parts = line.split("\t")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                errors.append(
                    f"THIRD-PARTY-LICENSES:{lineno}: malformed inventory row "
                    "(expected 'NEVRA\\tLICENSE')."
                )
                continue
            nevra, license_expr = parts
            if CONTROL_CHAR_RE.search(nevra) or CONTROL_CHAR_RE.search(license_expr):
                errors.append(
                    f"THIRD-PARTY-LICENSES:{lineno}: control character in inventory row."
                )
                continue
            if nevra in third_party_map:
                errors.append(
                    f"THIRD-PARTY-LICENSES:{lineno}: duplicate NEVRA entry {nevra!r}."
                )
                continue
            third_party_map[nevra] = license_expr

        manifest_keys = set(manifest_map)
        tp_keys = set(third_party_map)

        missing = sorted(manifest_keys - tp_keys)
        extra = sorted(tp_keys - manifest_keys)
        altered = sorted(
            nevra
            for nevra in (manifest_keys & tp_keys)
            if manifest_map[nevra] != third_party_map[nevra]
        )

        if missing:
            errors.append(
                f"THIRD-PARTY-LICENSES is missing {len(missing)} package(s) from rpm-manifest: "
                + ", ".join(missing)
            )
        if extra:
            errors.append(
                f"THIRD-PARTY-LICENSES has {len(extra)} extra package(s) not in rpm-manifest: "
                + ", ".join(extra)
            )
        for nevra in altered:
            errors.append(
                f"THIRD-PARTY-LICENSES license mismatch for {nevra}: "
                f"got {third_party_map[nevra]!r}, expected {manifest_map[nevra]!r}"
            )

    return errors


def _expected_nmap_srpm_from_rows(rows: list[ManifestRow], manifest_path: Path) -> str:
    """Return the single agreed SOURCERPM for all nmap-* rows in parsed manifest rows."""
    nmap_rows = [row for row in rows if row.nevra.startswith("nmap-")]
    if not nmap_rows:
        raise ValueError(f"No nmap-* package entries found in {manifest_path}")

    srpms = {row.sourcerpm for row in nmap_rows}
    if len(srpms) != 1:
        details = ", ".join(f"{row.nevra}->{row.sourcerpm}" for row in nmap_rows)
        raise ValueError(
            f"Conflicting SOURCERPM values across nmap-* packages in {manifest_path}: {details}"
        )

    expected = next(iter(srpms))
    if expected == "(none)" or not expected:
        raise ValueError(f"Invalid empty/(none) SOURCERPM for nmap-* packages in {manifest_path}")

    # Validate strict SRPM NVR filename format (Rule 1 / SI-10).
    parse_srpm_nvr(expected)
    return expected


def get_expected_nmap_srpm(manifest_path: Path) -> str:
    """Return the single agreed SOURCERPM for all nmap-* rows in rpm-manifest.txt."""
    manifest_path = Path(manifest_path)
    rows = parse_rpm_manifest(manifest_path)
    return _expected_nmap_srpm_from_rows(rows, manifest_path)


def _snapshot_srpm_to_private(srpm_path: Path, private_path: Path) -> str:
    """Copy SRPM via O_NOFOLLOW into a private 0600 file with size cap and clean fd handling."""
    src_fd: int | None = os.open(
        srpm_path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    )
    dest_fd: int | None = None
    try:
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"SRPM file is not a regular file: {srpm_path}")
        if st.st_size > MAX_SRPM_BYTES:
            raise ValueError(
                f"SRPM exceeds maximum allowed size of {MAX_SRPM_BYTES} bytes"
            )

        src_file = os.fdopen(src_fd, "rb")
        src_fd = None
        with src_file:
            dest_fd = os.open(
                private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
            )
            try:
                dest_file = os.fdopen(dest_fd, "wb")
                dest_fd = None
                with dest_file:
                    digest = hashlib.sha256()
                    total_bytes = 0
                    while True:
                        chunk = src_file.read(HASH_CHUNK_BYTES)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > MAX_SRPM_BYTES:
                            raise ValueError(
                                f"SRPM exceeds maximum allowed size of {MAX_SRPM_BYTES} bytes"
                            )
                        dest_file.write(chunk)
                        digest.update(chunk)
            except BaseException:
                try:
                    if dest_fd is not None:
                        try:
                            os.close(dest_fd)
                        finally:
                            dest_fd = None
                finally:
                    try:
                        os.unlink(private_path)
                    except FileNotFoundError:
                        pass
                raise
    finally:
        try:
            if dest_fd is not None:
                os.close(dest_fd)
        finally:
            if src_fd is not None:
                os.close(src_fd)

    return digest.hexdigest()


def _verify_fedora_key(path: Path) -> str:
    """Read and authenticate a single ASCII-armored OpenPGP v4 public key."""
    text = _read_regular_text_file(path, label="Fedora GPG key")
    match = re.fullmatch(
        r"\s*-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n"
        r"(?:[A-Za-z0-9-]+: [^\r\n]*\r?\n)*\r?\n"
        r"([A-Za-z0-9+/=\r\n]+)"
        r"-----END PGP PUBLIC KEY BLOCK-----\s*", text,
    )
    if not match:
        raise ValueError("Invalid Fedora GPG key armor")
    lines = match.group(1).splitlines()
    if lines and lines[-1].startswith("="):
        lines.pop()  # Optional armor CRC; the pinned fingerprint authenticates the key.
    try:
        data = base64.b64decode("".join(lines), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid Fedora GPG key encoding") from exc
    offset = 0
    fingerprints = []
    while offset < len(data):
        header = data[offset]
        offset += 1
        if not header & 0x80:
            raise ValueError("Invalid OpenPGP packet header")
        if header & 0x40:
            tag = header & 0x3f
            if offset >= len(data):
                raise ValueError("Truncated OpenPGP packet")
            length = data[offset]
            offset += 1
            if 192 <= length <= 223:
                if offset >= len(data):
                    raise ValueError("Truncated OpenPGP packet length")
                length = ((length - 192) << 8) + data[offset] + 192
                offset += 1
            elif length == 255:
                if offset + 4 > len(data):
                    raise ValueError("Truncated OpenPGP packet length")
                length = int.from_bytes(data[offset:offset + 4], "big")
                offset += 4
            elif length >= 224:
                raise ValueError("Partial OpenPGP packet lengths are not accepted")
        else:
            tag = (header >> 2) & 0x0f
            size = (1, 2, 4, 0)[header & 3]
            if not size or offset + size > len(data):
                raise ValueError("Invalid OpenPGP packet length")
            length = int.from_bytes(data[offset:offset + size], "big")
            offset += size
        if offset + length > len(data):
            raise ValueError("Truncated OpenPGP packet body")
        body = data[offset:offset + length]
        offset += length
        if tag in (5, 7):
            raise ValueError("Secret key packets are not accepted")
        if tag in (6, 14):
            if not body or body[0] != 4 or length > 65535:
                raise ValueError("OpenPGP key packet must be v4")
            if tag == 6:
                fingerprint = hashlib.sha1(
                    b"\x99" + length.to_bytes(2, "big") + body, usedforsecurity=False
                ).hexdigest().upper()
                fingerprints.append(fingerprint)
    if fingerprints != [FEDORA_44_PRIMARY_FINGERPRINT]:
        raise ValueError("Fedora GPG key primary fingerprint mismatch")
    return text


def verify_srpm_match(
    manifest_path: Path,
    *,
    srpm_name: str | None = None,
    srpm_file: Path | None = None,
    image_nmap_srpm: str | None = None,
    manifest_rows: list[ManifestRow] | None = None,
    gpg_key: Path = DEFAULT_GPG_KEY,
) -> dict[str, str | bool]:
    """Verify nmap SRPM name, image RPM query, and SRPM file/header against rpm-manifest.txt."""
    manifest_path = Path(manifest_path)
    if manifest_rows is None:
        manifest_rows = parse_rpm_manifest(manifest_path)
    expected = _expected_nmap_srpm_from_rows(manifest_rows, manifest_path)
    result: dict[str, str | bool] = {
        "expected_srpm": expected,
        "manifest": str(manifest_path),
    }

    if image_nmap_srpm is not None:
        normalized_image = image_nmap_srpm.rstrip("\r\n")
        if CONTROL_CHAR_RE.search(normalized_image) or normalized_image != expected:
            raise ValueError(
                f"Image nmap SOURCERPM mismatch: got {image_nmap_srpm!r}, expected {expected!r}"
            )
        result["image_nmap_srpm"] = normalized_image

    if srpm_name is not None:
        if CONTROL_CHAR_RE.search(srpm_name) or not srpm_name:
            raise ValueError(f"Invalid srpm_name value: {srpm_name!r}")
        base_name = os.path.basename(srpm_name)
        if base_name != expected:
            raise ValueError(
                f"SRPM name mismatch: basename({srpm_name!r})={base_name!r}, "
                f"expected {expected!r}"
            )
        result["srpm_name"] = base_name

    if srpm_file is not None:
        srpm_path = Path(srpm_file)
        if srpm_path.is_symlink():
            raise ValueError(f"SRPM file must not be a symlink: {srpm_path}")
        if not srpm_path.is_file():
            raise ValueError(f"SRPM file does not exist or is not a regular file: {srpm_path}")
        if srpm_path.name != expected:
            raise ValueError(
                f"SRPM filename mismatch: got {srpm_path.name!r}, expected {expected!r}"
            )

        if not RPM_BIN.is_file() or not os.access(RPM_BIN, os.X_OK):
            raise RuntimeError(f"RPM executable is missing or not executable: {RPM_BIN}")

        nmap_rows = [
            row for row in manifest_rows if row.nevra.rsplit("-", 2)[0] == "nmap"
        ]
        if len(nmap_rows) != 1:
            raise ValueError("Expected exactly one nmap package in rpm-manifest")
        version = nmap_rows[0].nevra.rsplit("-", 2)[1]
        epoch_parts = version.split(":")
        if len(epoch_parts) > 2 or (len(epoch_parts) == 2 and not epoch_parts[0].isdigit()):
            raise ValueError(f"Invalid nmap epoch in manifest: {nmap_rows[0].nevra!r}")
        expected_epoch = epoch_parts[0] if len(epoch_parts) == 2 else "0"

        with tempfile.TemporaryDirectory(prefix="netrecon-srpm-") as temp_dir:
            os.chmod(temp_dir, 0o700)
            private_path = Path(temp_dir) / expected
            srpm_sha256 = _snapshot_srpm_to_private(srpm_path, private_path)
            result["srpm_file"] = str(srpm_path)
            result["srpm_sha256"] = srpm_sha256

            key_text = _verify_fedora_key(Path(gpg_key))
            private_key = Path(temp_dir) / "fedora-key.asc"
            private_key.write_text(key_text, encoding="utf-8")
            db_path = Path(temp_dir) / "rpmdb"
            db_path.mkdir(mode=0o700)
            commands = [
                [str(RPMKEYS_BIN), "--dbpath", str(db_path), "--import", str(private_key)],
                [str(RPM_BIN), "--dbpath", str(db_path), "--checksig", "--verbose", "--", str(private_path)],
                [str(RPM_BIN), "-qp", "--qf",
                 "%{SOURCEPACKAGE}\t%{SOURCERPM}\t%{NAME}\t%{EPOCHNUM}\t"
                 "%{NAME}-%{VERSION}-%{RELEASE}.src.rpm", "--", str(private_path)],
                [str(RPM_BIN), "-K", "--nosignature", "--", str(private_path)],
            ]
            outputs = []
            for cmd in commands:
                try:
                    proc = subprocess.run(
                        cmd, capture_output=True, text=True, check=False, shell=False,
                        timeout=RPM_QUERY_TIMEOUT_SECONDS,
                        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                    )
                except (OSError, subprocess.SubprocessError) as exc:
                    raise ValueError(f"Failed to execute RPM verification on {srpm_path}: {exc}") from exc
                if proc.returncode != 0:
                    detail = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
                    raise ValueError(f"RPM verification failed for {srpm_path}: {detail}")
                if "--checksig" in cmd and not re.search(
                    r"(?im)^.*(?:RSA|DSA|ECDSA|EdDSA).*signature.*: OK\s*$", proc.stdout
                ):
                    raise ValueError(f"RPM signature missing or unverified for {srpm_path}")
                outputs.append(proc.stdout)
            result["signature_check"] = "verified"
            fields = outputs[2].strip().split("\t")
            expected_fields = ["1", "(none)", "nmap", expected_epoch, expected]
            if fields != expected_fields:
                raise ValueError(
                    f"RPM header mismatch for {srpm_path}: got {fields!r}, "
                    f"expected {expected_fields!r}"
                )
            result.update({
                "sourcepackage": fields[0], "sourcerpm": fields[1], "name": fields[2],
                "epoch": fields[3], "rpm_header_srpm": fields[4],
                "rpm_header_verified": "true", "digest_check_ok": True,
            })

    return result


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify THIRD-PARTY-LICENSES consistency with rpm-manifest.txt and NOTICE, "
            "and verify the matching Fedora nmap SRPM."
        )
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("rpm-manifest.txt"),
        help="Path to 3-column rpm-manifest.txt (default: rpm-manifest.txt)",
    )
    parser.add_argument(
        "--third-party",
        type=Path,
        default=Path("THIRD-PARTY-LICENSES"),
        help="Path to THIRD-PARTY-LICENSES (default: THIRD-PARTY-LICENSES)",
    )
    parser.add_argument(
        "--notice",
        type=Path,
        default=Path("NOTICE"),
        help="Path to NOTICE (default: NOTICE)",
    )
    parser.add_argument(
        "--srpm-name",
        type=str,
        default=None,
        help="Optional SRPM filename or URL/path whose basename must match expected nmap SRPM",
    )
    parser.add_argument(
        "--srpm-file",
        type=Path,
        default=None,
        help="Optional local SRPM file to verify filename, SHA-256, and RPM header NEVRA",
    )
    parser.add_argument("--gpg-key", type=Path, default=DEFAULT_GPG_KEY,
                        help="Fedora 44 primary public key file")
    parser.add_argument(
        "--image-nmap-srpm",
        type=str,
        default=None,
        help="Optional SOURCERPM queried from live image (rpm -q --qf '%%{SOURCERPM}\\n' nmap)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    errors: list[str] = []
    srpm_summary: dict[str, str | bool] | None = None
    manifest_rows: list[ManifestRow] | None = None

    try:
        manifest_rows = parse_rpm_manifest(args.manifest)
    except (ValueError, OSError) as exc:
        errors.append(str(exc))

    if manifest_rows is not None:
        try:
            errors.extend(
                verify_third_party_licenses(
                    args.manifest,
                    args.third_party,
                    args.notice,
                    manifest_rows=manifest_rows,
                )
            )
        except (ValueError, OSError) as exc:
            errors.append(str(exc))

        try:
            srpm_summary = verify_srpm_match(
                args.manifest,
                srpm_name=args.srpm_name,
                srpm_file=args.srpm_file,
                image_nmap_srpm=args.image_nmap_srpm,
                manifest_rows=manifest_rows,
                gpg_key=args.gpg_key,
            )
        except (ValueError, OSError, RuntimeError) as exc:
            errors.append(str(exc))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    summary = {
        "status": "ok",
        "manifest": str(args.manifest),
        "third_party": str(args.third_party),
        "notice": str(args.notice),
        "licenses_verified": True,
        "srpm": srpm_summary,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
