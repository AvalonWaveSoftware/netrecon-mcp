"""Build k deployment regression checks."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_butane_has_no_embedded_host_helpers():
    text = (ROOT / "deploy/fcos/netrecon-mcp.bu").read_text()
    assert "/usr/local/libexec/netrecon" not in text
    assert "/var/lib/netrecon-mcp/offline" not in text
    assert "image-pinned" not in text
