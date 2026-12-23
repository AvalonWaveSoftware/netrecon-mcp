"""Shared pytest fixtures and import-path setup for netrecon-mcp tests."""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

import pytest

_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))


@pytest.fixture
def ephemeral_token() -> str:
    """Return a freshly generated high-entropy URL-safe ASCII bearer token."""
    return secrets.token_urlsafe(32)
