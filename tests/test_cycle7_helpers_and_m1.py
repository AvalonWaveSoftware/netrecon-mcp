"""Build k deployment regression checks."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_cosign_key_is_explicitly_a_test_placeholder():
    key = (ROOT / "deploy/cosign.pub").read_text()
    assert "PLACEHOLDER TEST PUBLIC KEY" in key
    assert "BEGIN PRIVATE KEY" not in key
