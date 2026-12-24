"""Execute the real workflow label checks against a controlled inspect response."""

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = (
    ("ci.yml", "Verify OCI image labels", "localhost/netrecon-mcp:ci"),
    (
        "release.yml",
        "Verify built image labels, compliance files, and hardening",
        "localhost/netrecon-mcp:0.1.0-rc.1",
    ),
)


def run_blocks(text):
    """Extract run scripts without interpreting their contents as YAML."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = re.match(r"^( *)(?:-\s+)?run:\s*(.*?)\s*$", line)
        if not match:
            continue
        if not re.fullmatch(r"[|>][-+]?", match[2]):
            yield match[2]
            continue
        indent = len(match[1])
        block = []
        for following in lines[index + 1 :]:
            if following.strip() and len(following) - len(following.lstrip()) <= indent:
                break
            block.append(following)
        yield "\n".join(line[indent + 2 :] for line in block) + "\n"


def label_check(text, step):
    marker = f"      - name: {step}\n"
    assert text.count(marker) == 1
    step_text = text.split(marker, 1)[1].split("\n      - name:", 1)[0]
    blocks = list(run_blocks(step_text))
    assert len(blocks) == 1
    # The release step continues with in-container checks; stop after the first heredoc.
    match = re.search(r"(?m)^PY\s*$", blocks[0])
    assert match, "label-check heredoc terminator not found"
    return blocks[0][: match.end()] + "\n"


def inspect_labels():
    containerfile = (ROOT / "Containerfile").read_text(encoding="utf-8")
    match = re.search(r'org\.opencontainers\.image\.licenses="([^"]+)"', containerfile)
    assert match
    notice = (
        "netrecon-mcp and its container image cannot be shipped as a product or "
        "commercial product as is; internal use only unless you purchase an Nmap "
        "OEM license (https://nmap.org/oem/); BSD-3-Clause covers only "
        "netrecon-mcp's own code."
    )
    url = "https://github.com/AvalonWaveSoftware/netrecon-mcp"
    return {
        "org.opencontainers.image.title": "netrecon-mcp",
        "org.opencontainers.image.version": "0.1.0-rc.1",
        "org.opencontainers.image.description": (
            "Hardened read-only network reconnaissance MCP server. " + notice
        ),
        "com.avalonwavesoftware.notice.distribution": notice,
        "org.opencontainers.image.url": url,
        "org.opencontainers.image.vendor": "AvalonWave Software",
        "org.opencontainers.image.source": url,
        "org.opencontainers.image.documentation": url + "#readme",
        "org.opencontainers.image.revision": "0123456789abcdef",
        "org.opencontainers.image.created": "2026-01-02T03:04:05Z",
        "org.opencontainers.image.licenses": match[1],
        "org.opencontainers.image.base.name": "registry.fedoraproject.org/fedora:44",
        "org.opencontainers.image.base.digest": (
            "sha256:b41ade077b5e1c683a42508e6a5735a85a07f22fd9840fa5738df83a2e77acba"
        ),
    }


@pytest.mark.parametrize(("filename", "step", "image"), WORKFLOWS)
def test_workflow_label_check_executes_and_cleans_up(tmp_path, filename, step, image):
    text = (ROOT / ".github" / "workflows" / filename).read_text(encoding="utf-8")
    script = label_check(text, step)
    assert "/usr/bin/python3 -I -S" in script
    script = script.replace("/usr/bin/python3", shlex.quote(sys.executable))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3").symlink_to(sys.executable)
    tmp_dir = tmp_path / "tmp"
    tmp_dir.mkdir()
    payload = tmp_path / "inspect.json"
    payload.write_text(json.dumps([{"Config": {"Labels": inspect_labels()}}]), encoding="utf-8")
    podman = bin_dir / "podman"
    podman.write_text(
        '#!/bin/bash\n'
        '[[ "$#" == 3 && "$1" == image && "$2" == inspect && "$3" == "$EXPECTED_IMAGE" ]]'
        ' || exit 2\n'
        'cat "$INSPECT_PAYLOAD"\n',
        encoding="utf-8",
    )
    podman.chmod(0o755)
    env = os.environ | {
        "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
        "TMPDIR": str(tmp_dir),
        "INSPECT_PAYLOAD": str(payload),
        "EXPECTED_IMAGE": image,
        "VERSION": "0.1.0-rc.1",
        "VCS_REF": "0123456789abcdef",
        "BUILD_DATE": "2026-01-02T03:04:05Z",
    }
    result = subprocess.run(
        ["/bin/bash", "-eo", "pipefail", "-c", script],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert not list(tmp_dir.iterdir()), "temporary inspect files were not cleaned up"


@pytest.mark.parametrize(("filename", "_step", "_image"), WORKFLOWS)
def test_workflow_run_blocks_avoid_unsafe_interpolation_and_piped_heredocs(
    filename, _step, _image
):
    text = (ROOT / ".github" / "workflows" / filename).read_text(encoding="utf-8")
    blocks = list(run_blocks(text))
    assert blocks
    for block in blocks:
        assert not re.search(r"\|\s*(?:[^\s|]*/)?python3\s+-\s*<<", block)
        assert not re.search(r"\$\{\{.*?\}\}", block, re.DOTALL)


@pytest.mark.parametrize(("filename", "_step", "_image"), WORKFLOWS)
@pytest.mark.parametrize(
    ("directory_mode", "placeholder", "token_file", "bytecode", "unbuffered", "passes"),
    [
        ("0:0:755", None, "correct", None, None, True),
        ("0:0:777", None, "correct", None, None, False),
        ("0:0:755", "0:0:444:5", "correct", None, None, False),
        ("0:0:555", "0:0:444:0", "correct", None, None, True),
        ("0:0:755", None, "wrong", None, None, False),
        ("0:0:755", None, None, None, None, False),
        ("0:0:755", None, "correct", "1", None, False),
        ("0:0:755", None, "correct", None, "1", False),
    ],
)
def test_workflow_container_secret_permissions(
    tmp_path, filename, _step, _image, directory_mode, placeholder, token_file,
    bytecode, unbuffered, passes,
):
    text = (ROOT / ".github" / "workflows" / filename).read_text(encoding="utf-8")
    lines = [
        line.strip() for line in text.splitlines()
        if ("stat -c" in line and "/run/secrets" in line)
        or "${MCP_TOKEN_FILE:-}" in line
        or "${PYTHONDONTWRITEBYTECODE:-}" in line
    ]
    assert len(lines) == 4
    placeholder_path = tmp_path / "placeholder"
    if placeholder is not None:
        placeholder_path.touch()
    lines[1] = lines[1].replace(
        "[ -e /run/secrets/netrecon_mcp_bearer_token ]",
        f"[ -e {shlex.quote(str(placeholder_path))} ]",
    )
    stat_stub = tmp_path / "stat"
    stat_stub.write_text(
        '#!/bin/sh\n'
        'case "$1:$2:$3" in\n'
        '  -c:%u:%g:%a:/run/secrets) echo "$DIRECTORY_MODE" ;;\n'
        '  -c:%u:%g:%a:%s:/run/secrets/netrecon_mcp_bearer_token) echo "$PLACEHOLDER" ;;\n'
        '  *) exit 1 ;;\n'
        'esac\n',
        encoding="utf-8",
    )
    stat_stub.chmod(0o755)
    env = os.environ.copy()
    for name in ("MCP_TOKEN_FILE", "PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED"):
        env.pop(name, None)
    env.update({
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "DIRECTORY_MODE": directory_mode,
        "PLACEHOLDER": placeholder or "",
    })
    if token_file is not None:
        env["MCP_TOKEN_FILE"] = (
            "/run/secrets/netrecon_mcp_bearer_token" if token_file == "correct" else token_file
        )
    if bytecode is not None:
        env["PYTHONDONTWRITEBYTECODE"] = bytecode
    if unbuffered is not None:
        env["PYTHONUNBUFFERED"] = unbuffered
    result = subprocess.run(
        ["/bin/sh", "-eu", "-c", "\n".join(lines + [":"])], env=env,
        capture_output=True, text=True, check=False,
    )
    assert (result.returncode == 0) == passes, result.stderr
