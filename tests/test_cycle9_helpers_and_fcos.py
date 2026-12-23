"""Regression checks for cycle 9 deployment helpers."""

import os
import hashlib
import stat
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

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux helper utilities")
    def test_verified_image_markers(self):
        for helper in ("pull", "offline"):
            for outcome in ("success", "failure", "symlink"):
                with self.subTest(helper=helper, outcome=outcome), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    bindir = root / "bin"
                    bindir.mkdir()
                    marker = root / "pin" / "image-pinned"
                    if outcome == "symlink":
                        marker.parent.mkdir()
                        marker.symlink_to(root / "target")
                    digest_id = "b" * 64
                    manifest = ('{"config":{"digest":"sha256:' + digest_id + '"}}').encode()
                    manifest_path = root / "manifest"
                    manifest_path.write_bytes(manifest)
                    digest = hashlib.sha256(manifest).hexdigest()
                    payload = b"image archive"
                    archive = root / "source"
                    archive.write_bytes(payload)
                    reported = "c" * 64 if outcome == "failure" else digest_id
                    podman = bindir / "podman"
                    podman.write_text(f'''#!/bin/bash
case "$1" in
 pull|images|rmi) exit 0 ;;
 load) printf 'Loaded image: example:latest\n' ;;
 image) if [[ "$*" == *Digest* ]]; then printf '%s %s\n' '{digest}' '{reported}'; else printf '%s\n' '{reported}'; fi ;;
esac
''')
                    podman.chmod(0o755)
                    skopeo = bindir / "skopeo"
                    skopeo.write_text(f'#!/bin/bash\ncat "{manifest_path}"\n')
                    skopeo.chmod(0o755)
                    script = (ROOT / f"scripts/netrecon-{'pull-verify' if helper == 'pull' else 'offline-load'}.sh").read_text()
                    script = script.replace('/usr/bin/bash -p', '/bin/bash')
                    script = script.replace('PATH="/usr/sbin:/usr/bin:/sbin:/bin"', f'PATH="{bindir}:/usr/sbin:/usr/bin:/sbin:/bin"')
                    script = script.replace('[[ "$(id -u)" == 0 ]] || fail "Root is required"', ':')
                    script = script.replace('marker=/var/lib/netrecon-mcp/image-pinned', f'marker="{marker}"')
                    script = script.replace('chown 0:0 -- "$dir"', ':')
                    script = script.replace('check_ancestors "$dir"', ':').replace('check_ancestors "$marker"', ':')
                    script = script.replace('check_ancestors "$image_lockfile"', ':')
                    script = script.replace('check_ancestors "$archive"', ':')
                    script = script.replace('image_lockfile=/run/lock/netrecon-image.lock', f'image_lockfile="{root / "lock"}"')
                    script = script.replace('0:0:600', f'{os.getuid()}:{os.getgid()}:600')
                    for path in ('/etc/containers/policy.json', '/etc/containers/registries.d/netrecon-mcp.yaml', '/etc/containers/keys/netrecon-mcp-cosign.pub'):
                        script = script.replace(f'check_file {path}', ':')
                    offline_dir = root / "offline"
                    offline_dir.mkdir(mode=0o700)
                    script = script.replace('offline_dir=/var/lib/netrecon-mcp/offline', f'offline_dir="{offline_dir}"')
                    script = script.replace('0:0:700', f'{os.getuid()}:{os.getgid()}:700')
                    adapted = root / "helper"
                    adapted.write_text(script)
                    adapted.chmod(0o755)
                    args = [f'ghcr.io/avalonwavesoftware/netrecon-mcp@sha256:{digest}'] if helper == "pull" else [str(archive), hashlib.sha256(payload).hexdigest(), digest, digest_id]
                    # Pull validates the digest, so simulate its verification failure there.
                    if helper == "pull" and outcome == "failure":
                        podman.write_text(podman.read_text().replace(f"'{digest}' '{reported}'", f"'{'d' * 64}' '{reported}'"))
                    result = subprocess.run([str(adapted), *args], capture_output=True, text=True)
                    if outcome == "success":
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(marker.read_text(), f"sha256:{digest} sha256:{digest_id}\n")
                        self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o644)
                        self.assertEqual(stat.S_IMODE(marker.parent.stat().st_mode), 0o755)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        if outcome == "symlink":
                            self.assertTrue(marker.is_symlink())
                            self.assertFalse((root / "target").exists())
                        else:
                            self.assertFalse(marker.exists())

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
