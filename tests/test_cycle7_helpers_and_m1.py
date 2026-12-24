"""Build k deployment regression checks."""

from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def test_cosign_key_is_valid_public_key_not_placeholder():
    key_path = ROOT / "deploy/cosign.pub"
    key = key_path.read_text()
    assert "-----BEGIN PUBLIC KEY-----" in key
    assert "-----END PUBLIC KEY-----" in key
    assert "PLACEHOLDER" not in key
    assert "BEGIN PRIVATE KEY" not in key
    assert "ENCRYPTED COSIGN PRIVATE KEY" not in key
    subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(key_path), "-noout"],
        check=True,
    )
