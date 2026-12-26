"""System FCOS, release signing, and privileged helper contracts."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/release.yml"
REPO = "ghcr.io/avalonwavesoftware/netrecon-mcp"








@pytest.mark.parametrize(
    "path",
    [
        ROOT / "Containerfile",
        ROOT / "README.md",
        ROOT / "deploy/fcos/policy.json",
        ROOT / "deploy/fcos/registries.d/netrecon-mcp.yaml",
    ],
)
def test_selinux_enforcement_is_not_disabled(path):
    assert not re.search(r"label\s*=\s*disable|SecurityLabelDisable\s*=\s*true",
                         path.read_text(), re.IGNORECASE)




def _workflow_steps():
    text = WORKFLOW.read_text()
    job = text.split("  push-sign-attest-verify:\n", 1)[1].split("  tag-and-release:\n", 1)[0]
    steps = re.split(r"(?m)^      - name: ", job)[1:]
    return text, job, dict(step.split("\n", 1) for step in steps)


def _run_body(step):
    match = re.search(r"(?ms)^        run: \|\n(.*?)(?=^        [a-z-]+:|\Z)", step)
    assert match
    return match[1]


def test_release_tag_environment_and_ancestry_guard():
    _, job, steps = _workflow_steps()
    assert re.search(r"(?m)^    environment: release$", job)
    assert re.search(r"(?m)^    if: startsWith\(github.ref, 'refs/tags/v'\)$", job)
    guard = steps["Guard release tag and main ancestry"]
    assert "GITHUB_REF_VAL: ${{ github.ref }}" in guard
    assert "GITHUB_SHA_VAL: ${{ github.sha }}" in guard
    run = _run_body(guard)
    assert "^refs/tags/v" in run
    assert 'git merge-base --is-ancestor "${GITHUB_SHA_VAL}" origin/main' in run
    assert "${{" not in run


def test_release_signing_secrets_are_confined_and_never_echoed():
    text, _, steps = _workflow_steps()
    signing = steps["Sign container image with Cosign release key"]
    run = _run_body(signing)
    for secret in ("COSIGN_PRIVATE_KEY", "COSIGN_PASSWORD"):
        assert text.count(secret) == signing.count(secret)
        assert re.search(rf"(?m)^          {secret}: \${{{{ secrets\.{secret} }}}}$", signing)
        assert not re.search(rf"(?m)^\s*(?:echo|printf)\b.*{secret}", run)
    assert "--key env://COSIGN_PRIVATE_KEY" in run
    assert not re.search(r"(?m)^\s*set\s+-[a-z]*x", run)


def test_release_dual_signing_and_verification():
    _, _, steps = _workflow_steps()
    keyless = steps["Sign container image keyless (Sigstore OIDC)"]
    assert "cosign sign --yes" in _run_body(keyless)
    assert "COSIGN_PRIVATE_KEY" not in keyless and "COSIGN_PASSWORD" not in keyless
    verify = _run_body(steps["Verify key-based and keyless Cosign signatures"])
    assert "cosign verify --key deploy/cosign.pub" in verify
    assert "--certificate-identity-regexp" in verify
    assert "--certificate-oidc-issuer" in verify
    assert "https://token.actions.githubusercontent.com" in verify
    key = (ROOT / "deploy/cosign.pub").read_text()
    assert "-----BEGIN PUBLIC KEY-----" in key
    assert "-----END PUBLIC KEY-----" in key
    assert not re.search(r"BEGIN [A-Z ]*PRIVATE KEY", key, re.IGNORECASE)
