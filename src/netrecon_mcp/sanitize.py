"""Sanitize untrusted output for display and structured logs."""
import json
import re
import sys
from typing import Any

_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\|$)|[ -/]*[@-~]?)|\x9b[0-?]*[ -/]*[@-~]|\x9d[^\x07\x9c]*(?:\x07|\x9c|$)")
_BIDI = set(range(0x202a, 0x202f)) | set(range(0x2066, 0x206a)) | {0x200e, 0x200f, 0x061c}


def sanitize_output(raw: bytes, max_bytes: int) -> tuple[str, bool]:
    if max_bytes < 0:
        raise ValueError("Invalid output limit")
    text = _ESCAPE.sub("", raw[:max_bytes].decode("utf-8", errors="replace"))
    text = "".join(c for c in text if (ord(c) not in _BIDI and
                   (c in "\n\t" or (ord(c) >= 32 and not 0x7f <= ord(c) <= 0x9f))))
    return text, len(raw) > max_bytes


def sanitize_log_str(value: str, max_len: int = 256) -> str:
    return sanitize_output(str(value).encode("utf-8", "replace"), max(0, max_len) * 4)[0].replace("\n", " ").replace("\t", " ")[:max_len]


def log_event(event: str, **fields: Any) -> None:
    safe = {"event": sanitize_log_str(event)}
    for key, value in fields.items():
        if any(word in key.lower() for word in ("token", "secret", "authorization", "stdout", "stderr", "output")):
            continue
        safe[sanitize_log_str(key)] = sanitize_log_str(str(value))
    print(json.dumps(safe, ensure_ascii=True), file=sys.stderr, flush=True)


def sanitize_single_line(text: str, max_len: int = 8192) -> str:
    """Remove terminal escapes and control characters from untrusted text."""
    if max_len < 0:
        raise ValueError("Invalid output limit")
    text = _ESCAPE.sub("", text)
    return "".join(" " if c in "\r\n\t" else c for c in text
                   if ord(c) not in _BIDI and (c in "\r\n\t" or
                   (ord(c) >= 32 and not 0x7f <= ord(c) <= 0x9f)))[:max_len]
