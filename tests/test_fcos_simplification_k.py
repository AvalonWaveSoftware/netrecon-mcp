"""Build k stock FCOS, supply-chain, and deployment contracts."""

import ast
import json
import re
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "ghcr.io/avalonwavesoftware/netrecon-mcp"
ENV = {
    "MCP_OAUTH_ISSUERS", "MCP_OAUTH_AUDIENCES", "MCP_OAUTH_REQUIRED_SCOPES",
    "MCP_OAUTH_ALLOWED_TENANT_IDS", "MCP_OAUTH_ALLOWED_CLIENT_IDS",
    "MCP_PUBLIC_ORIGIN", "MCP_TRUSTED_PROXIES", "MCP_ALLOWED_CIDRS",
    "MCP_ALLOWED_HOSTS", "MCP_TOKEN_FILE",
}


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def embedded(destination):
    text = read("deploy/fcos/netrecon-mcp.bu")
    entries = re.split(r"(?m)^    - path: ", text)[1:]
    for entry in entries:
        path, _, body = entry.partition("\n")
        if path == destination:
            return textwrap.dedent(body.split("        inline: |\n", 1)[1])
    raise AssertionError(f"missing embedded file: {destination}")


def test_quadlets_and_environment():
    """QA-K-L4 / T-FCOS-K / SR-DEPLOY / V-CONTRACT: verify deployment contract."""
    for name in ("netrecon-mcp.container", "netrecon-mcp-host.container"):
        unit = read("deploy/" + name)
        for line in (
            "ContainerName=netrecon-mcp", f"Image={REPO}@sha256:<RELEASE_DIGEST>",
            "Pull=missing", "UserNS=auto", "User=10001:10001", "ReadOnly=true",
            "DropCapability=ALL", "NoNewPrivileges=true", "SecurityLabelType=container_t",
            "Secret=netrecon_mcp_bearer_token,type=mount,target=/run/secrets/"
            "netrecon_mcp_bearer_token,uid=10001,gid=10001,mode=0400",
            "Restart=on-failure", "MemoryMax=256M", "TasksMax=128",
        ):
            assert unit.splitlines().count(line) == 1
        assert {line.removeprefix("PodmanArgs=--env=") for line in unit.splitlines()
                if line.startswith("PodmanArgs=--env=")} == ENV
        assert "ExecStartPre=" not in unit
        assert "DefaultDependencies=false" not in unit
        assert "image-pinned" not in unit
    assert "PublishPort=127.0.0.1:8080:8080" in read("deploy/netrecon-mcp.container")
    assert "Network=host" in read("deploy/netrecon-mcp-host.container")
    assert "ConditionPathExists=|/etc/systemd/system/netrecon-mcp-host.service.d/oauth.conf" in read("deploy/netrecon-mcp-host.container")
    assert "ConditionPathExists=|/etc/systemd/system/netrecon-mcp.service.d/oauth.conf" in read("deploy/netrecon-mcp.container")


def test_signed_registry_only_and_exact_parity():
    """QA-K-L4 / T-FCOS-K / SR-DEPLOY / V-CONTRACT: verify deployment contract."""
    policy = json.loads(read("deploy/fcos/policy.json"))
    assert policy == {"default": [{"type": "reject"}], "transports": {"docker": {
        REPO: [{"type": "sigstoreSigned", "keyPath": "/etc/pki/containers/netrecon-mcp-cosign.pub",
                "signedIdentity": {"type": "exactRepository", "dockerRepository": REPO}}]}}}
    for destination, source in (
        ("/etc/containers/policy.json", "deploy/fcos/policy.json"),
        ("/etc/containers/registries.d/netrecon-mcp.yaml", "deploy/fcos/registries.d/netrecon-mcp.yaml"),
        ("/etc/pki/containers/netrecon-mcp-cosign.pub", "deploy/cosign.pub"),
        ("/etc/containers/systemd/netrecon-mcp.container", "deploy/netrecon-mcp.container"),
    ):
        assert embedded(destination) == read(source)
    assert "use-sigstore-attachments: true" in read("deploy/fcos/registries.d/netrecon-mcp.yaml")
    assert "PLACEHOLDER TEST PUBLIC KEY" in read("deploy/cosign.pub")


def test_stock_fcos_accounts_and_no_helpers():
    """QA-K-L4 / T-FCOS-K / SR-DEPLOY / V-CONTRACT: verify deployment contract."""
    bu = read("deploy/fcos/netrecon-mcp.bu")
    assert "variant: fcos\nversion: 1.5.0" in bu
    assert bu.count('inline: "containers:1000000:65536\\n"') == 2
    users = bu.split("storage:", 1)[0]
    admin = users.split("- name: admin", 1)[1].split("- name: containers", 1)[0]
    netrecon = users.split("- name: netrecon\n      primary_group", 1)[1]
    assert "<SSH_PUBLIC_KEY>" in admin
    assert "shell: /sbin/nologin" in netrecon and "ssh_authorized_keys" not in netrecon
    for forbidden in ("/usr/local/libexec/netrecon", "/var/lib/netrecon-mcp/offline",
                      "image-pinned", "oci-archive", "rpm-ostree", "lockfile"):
        assert forbidden not in bu
    for name in ("netrecon-pull-verify.sh", "netrecon-offline-load.sh",
                 "netrecon-secret-provision.sh"):
        assert not (ROOT / "scripts" / name).exists()


def test_readme_operation_and_notice():
    """QA-K-L4 / T-FCOS-K / SR-DEPLOY / V-CONTRACT: verify deployment contract."""
    text = read("README.md")
    for required in ("sudo journalctl -u netrecon-mcp.service", "sudo podman logs netrecon-mcp",
                     "Scanning requires authorization from the network owner.",
                     "podman secret create netrecon_mcp_bearer_token -", "<RELEASE_DIGEST>",
                     "ab3be6b7-f5df-413d-ac2d-abf1e3fd9c0b", "None / anonymous"):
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
        for block in re.findall(r"<<['\"]?PY['\"]?\n(.*?)\n\s*PY\s*$", text, re.M | re.S):
            ast.parse(textwrap.dedent(block))
