"""Regression checks for cycle 9 deployment helpers."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
OFFLINE = (ROOT / "scripts/netrecon-offline-load.sh").read_text()
SECRET = (ROOT / "scripts/netrecon-secret-provision.sh").read_text()
BUTANE = (ROOT / "deploy/fcos/netrecon-mcp.bu").read_text()


def embedded_python(script: str, marker: str) -> str:
    section = script.split(marker, 1)[1]
    return section.split("\nPYCODE", 1)[0].lstrip("\n")


class Cycle9Tests(unittest.TestCase):
    def test_butane_embedded_sources_and_users(self):
        mapping = {
            "/etc/containers/policy.json": "deploy/fcos/policy.json",
            "/etc/containers/registries.d/netrecon-mcp.yaml": "deploy/fcos/registries.d/netrecon-mcp.yaml",
            "/etc/containers/keys/netrecon-mcp-cosign.pub": "deploy/cosign.pub",
            "/etc/containers/systemd/netrecon-mcp.container": "deploy/netrecon-mcp.container",
            **{f"/usr/local/libexec/netrecon/{name}": f"scripts/{name}" for name in (
                "netrecon-pull-verify.sh", "netrecon-offline-load.sh", "netrecon-secret-provision.sh"
            )},
        }
        for target, source in mapping.items():
            block = BUTANE.split(f"    - path: {target}\n", 1)[1]
            block = block.split("    - path: ", 1)[0]
            content = textwrap.dedent(block.split("        inline: |\n", 1)[1])
            self.assertEqual(content.encode(), (ROOT / source).read_bytes(), target)
        self.assertIn("- name: containers\n      system: true\n      shell: /sbin/nologin\n      no_create_home: true", BUTANE)
        self.assertNotRegex(BUTANE, r"(?m)^\s*name: netrecon-mcp\.service$")
        for path in ("/etc/subuid", "/etc/subgid"):
            self.assertIn(f'- path: {path}\n      append:\n        - inline: "containers:1000000:65536\\n"', BUTANE)

    def test_quadlet_guard(self):
        for name in ("netrecon-mcp.container", "netrecon-mcp-host.container"):
            unit = (ROOT / "deploy" / name).read_text()
            self.assertIn("ConditionPathExists=/var/lib/netrecon-mcp/image-pinned", unit)
            guard = next(line for line in unit.splitlines() if line.startswith("ExecStartPre="))
            command = guard.split("/bin/sh -c '", 1)[1][:-1].replace("$$", "$")
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / name
                command = command.replace(f"/etc/containers/systemd/{name}", str(path))
                path.write_text(unit)
                placeholder = subprocess.run(["/bin/sh", "-c", command], capture_output=True)
                self.assertNotEqual(placeholder.returncode, 0)
                self.assertIn(b"Refusing to start", placeholder.stderr)
                self.assertIn("@sha256:<IMAGE_DIGEST>", unit)
                path.write_text(unit.replace("<IMAGE_DIGEST>", "0" * 64))
                zero = subprocess.run(["/bin/sh", "-c", command], capture_output=True)
                self.assertNotEqual(zero.returncode, 0)
                self.assertIn(b"Refusing to start", zero.stderr)
                path.write_text(unit.replace("<IMAGE_DIGEST>", "a" * 64))
                self.assertEqual(subprocess.run(["/bin/sh", "-c", command], capture_output=True).returncode, 0)
                path.unlink()
                self.assertNotEqual(subprocess.run(["/bin/sh", "-c", command], capture_output=True).returncode, 0)

    def test_staging_rejects_special_and_large_files(self):
        code = embedded_python(OFFLINE, "<<'PYCODE' || fail \"Invalid staging archive\"")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            target = root / "target"
            source.write_bytes(b"archive")
            def copy(path):
                target.write_bytes(b"")
                return subprocess.run([sys.executable, "-c", code, str(path), str(target)], timeout=3)
            self.assertEqual(copy(source).returncode, 0)
            self.assertEqual(target.read_bytes(), b"archive")
            link = root / "link"
            link.symlink_to(source)
            self.assertNotEqual(copy(link).returncode, 0)
            self.assertFalse(target.exists())
            fifo = root / "fifo"
            os.mkfifo(fifo)
            self.assertNotEqual(copy(fifo).returncode, 0)
            self.assertFalse(target.exists())
            with source.open("wb") as file:
                file.truncate(2147483649)
            self.assertNotEqual(copy(source).returncode, 0)
            self.assertFalse(target.exists())

    def test_token_policy_and_newline(self):
        code = embedded_python(SECRET, "<<'PYCODE' || fail \"Invalid token\"")
        valid = b"Abcdef0123456789!@#$%^&*ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        cases = [(valid, True), (valid + b"\n", True), (valid + b"\r\n", True),
                 (valid[:43], True), ((valid * 11)[:512], True),
                 (valid[:42], False), ((valid * 11)[:513], False), (valid + b" ", False),
                 (valid + b"\xff", False), (b"abcdefghijk" * 5, False),
                 (b"a" * 100 + b"bcdefghijkl", False), (valid + b"\n\n", False)]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "token"
            for token, accepted in cases:
                path.write_bytes(token)
                result = subprocess.run([sys.executable, "-c", code, str(path)], capture_output=True)
                self.assertEqual(result.returncode == 0, accepted, repr(token))
                if accepted:
                    self.assertEqual(path.read_bytes(), token.removesuffix(b"\n").removesuffix(b"\r"))

    def test_rollback_preserves_unrelated_and_preexisting_images(self):
        version = subprocess.run(["/bin/bash", "-c", "(( BASH_VERSINFO[0] >= 4 ))"])
        if version.returncode:
            self.skipTest("Bash 4 or newer is required")
        function = "cleanup_newly_loaded_images() {" + OFFLINE.split(
            "cleanup_newly_loaded_images() {", 1
        )[1].split("\n}", 1)[0] + "\n}"
        with tempfile.TemporaryDirectory() as tmp:
            calls = Path(tmp) / "calls"
            script = f'''
set -eu
archive_id={"a" * 64}
concurrent_id={"b" * 64}
declare -A preexisting_ids=()
podman() {{ printf '%s\\n' "$*" >> "$1_unused"; }}
{function}
cleanup_newly_loaded_images
preexisting_ids[$archive_id]=1
cleanup_newly_loaded_images
'''
            script = script.replace('$1_unused', str(calls))
            subprocess.run(["/bin/bash", "-c", script], check=True)
            self.assertEqual(calls.read_text().splitlines(), [f"rmi --force -- {'a' * 64}"])

    def test_lock_rejects_symlink_wrong_mode_and_owner(self):
        for script in (OFFLINE, (ROOT / "scripts/netrecon-pull-verify.sh").read_text()):
            section = script.split('[[ ! -L "$image_lockfile" ]] || fail "Untrusted image store lockfile"', 1)[1]
            section = '[[ ! -L "$image_lockfile" ]] || fail "Untrusted image store lockfile"' + section.split('exec 8<>"$image_lockfile"', 1)[0]
            with tempfile.TemporaryDirectory() as tmp:
                lock = Path(tmp) / "lock"
                target = Path(tmp) / "target"
                target.touch(mode=0o600)
                lock.symlink_to(target)
                for kind, metadata in (("symlink", "0:0:600"), ("mode", "0:0:644"), ("owner", "123:0:600")):
                    if kind == "mode":
                        lock.unlink()
                        lock.touch(mode=0o600)
                    program = 'fail() { echo "$*" >&2; exit 1; }; stat() { printf "%s\\n" "$1_metadata"; }; image_lockfile="$1"; ' + section
                    program = program.replace('$1_metadata', metadata)
                    result = subprocess.run(["/bin/bash", "-c", program, "test", str(lock)], capture_output=True)
                    self.assertNotEqual(result.returncode, 0, kind)
                    self.assertIn(b"Untrusted image store lockfile", result.stderr)

    def test_rollback_and_lock_contracts(self):
        cleanup = OFFLINE.split("cleanup_newly_loaded_images() {", 1)[1].split("\n}", 1)[0]
        self.assertIn('local -a rollback_ids=("$archive_id")', cleanup)
        self.assertIn('for id in "${rollback_ids[@]}"', cleanup)
        self.assertIn('preexisting_ids[$id]', cleanup)
        self.assertNotIn("podman images", cleanup)
        self.assertIn('[[ "$archive_id" == "$expected_id" ]]', OFFLINE)
        for script in (OFFLINE, (ROOT / "scripts/netrecon-pull-verify.sh").read_text()):
            self.assertIn('set -o noclobber', script)
            self.assertIn('== 0:0:600', script)
            self.assertIn('! -L "$image_lockfile"', script)
            self.assertIn('"$image_lockfile" -ef "/proc/$$/fd/8"', script)
            self.assertRegex(script, re.compile(r'flock -w 30 8'))


if __name__ == "__main__":
    unittest.main()
