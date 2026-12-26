"""Build k stock FCOS, supply-chain, and deployment contracts."""

import ast
import json
import re
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "ghcr.io/avalonwavesoftware/netrecon-mcp"


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def test_signed_registry_only_and_exact_parity():
    """QA-K-L4 / T-FCOS-K / SR-DEPLOY / V-CONTRACT: verify deployment contract."""
    policy = json.loads(read("deploy/fcos/policy.json"))
    assert policy == {
        "default": [{"type": "reject"}],
        "transports": {
            "docker": {
                REPO: [
                    {
                        "type": "sigstoreSigned",
                        "keyPath": "/etc/pki/containers/netrecon-mcp-cosign.pub",
                        "signedIdentity": {
                            "type": "exactRepository",
                            "dockerRepository": REPO,
                        },
                    }
                ]
            }
        },
    }
    registries = read("deploy/fcos/registries.d/netrecon-mcp.yaml")
    assert REPO in registries
    assert "use-sigstore-attachments: true" in registries
    cosign_pub = read("deploy/cosign.pub")
    assert "-----BEGIN PUBLIC KEY-----" in cosign_pub
    assert "-----END PUBLIC KEY-----" in cosign_pub
    assert "PLACEHOLDER" not in cosign_pub


def test_no_privileged_helper_scripts():
    """QA-K-L4 / T-FCOS-K / SR-DEPLOY / V-CONTRACT: verify removed privileged helper scripts."""
    for name in (
        "netrecon-pull-verify.sh",
        "netrecon-offline-load.sh",
        "netrecon-secret-provision.sh",
    ):
        assert not (ROOT / "scripts" / name).exists()


def test_readme_operation_and_notice():
    """QA-K-L4 / T-FCOS-K / SR-DEPLOY / V-CONTRACT: verify deployment contract."""
    text = read("README.md")
    for required in (
        "sudo podman logs netrecon-mcp",
        "Scanning requires authorization from the network owner.",
        "<RELEASE_DIGEST>",
        "ab3be6b7-f5df-413d-ac2d-abf1e3fd9c0b",
        "Do **not** configure anonymous authentication.",
    ):
        assert required in text
    assert read("NOTICE").strip() in text


def test_workflow_inline_python_and_action_pins():
    """QA-K-L4 / T-FCOS-K / SR-DEPLOY / V-CONTRACT: verify deployment contract."""
    for name in ("ci.yml", "release.yml"):
        text = read(".github/workflows/" + name)
        assert not re.search(r"(?m)^\s*assert\s", text)
        assert not re.search(r"netrecon-(?:offline-load|pull-verify|secret-provision)\.sh", text)
        assert "/usr/bin/python3 -I -S scripts/verify_srpm_and_licenses.py" in text
        assert '/usr/bin/python3 -I -S - <<"PY"' in text
        for line in text.splitlines():
            if re.search(r"\buses:\s*[^#\s]+", line):
                assert re.search(r"uses:\s*[^\s@]+@[0-9a-f]{40}(?:\s|$)", line)
        for block in re.findall(r"<<['\"]?PY['\"]?\n(.*?)\n\s*PY\s*$", text, re.MULTILINE | re.DOTALL):
            ast.parse(textwrap.dedent(block))
