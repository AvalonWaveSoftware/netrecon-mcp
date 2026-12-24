"""Build k deployment regression checks."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_removed_helper_scripts_are_absent():
    for name in ("netrecon-pull-verify.sh", "netrecon-offline-load.sh",
                 "netrecon-secret-provision.sh"):
        assert not (ROOT / "scripts" / name).exists()
