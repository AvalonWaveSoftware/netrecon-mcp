"""Regression tests for private SRPM snapshots and TLS deadlines."""
import hashlib
import importlib.util
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from netrecon_mcp import http_check

SPEC = importlib.util.spec_from_file_location(
    "cycle6_verifier", Path(__file__).resolve().parents[1] / "scripts/verify_srpm_and_licenses.py"
)
verifier = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = verifier
SPEC.loader.exec_module(verifier)


@pytest.mark.parametrize("fail", [False, True])
def test_srpm_snapshot_survives_original_replacement_and_is_cleaned(tmp_path, fail):
    name = "nmap-7.92-11.fc44.src.rpm"
    manifest = tmp_path / "manifest"
    manifest.write_text(f"nmap-4:7.92-11.fc44.x86_64\t{name}\tMIT\n")
    source = tmp_path / name
    original = b"original SRPM bytes"
    source.write_bytes(original)
    rpm = tmp_path / "rpm"
    rpm.write_text("rpm")
    rpm.chmod(0o700)
    paths = []

    def run(argv, **kwargs):
        assert kwargs["shell"] is False
        if "--import" in argv:
            return subprocess.CompletedProcess(argv, 0, "", "")
        private = Path(argv[-1])
        paths.append(private)
        assert argv[-2] == "--" and private != source
        assert stat.S_IMODE(private.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(private.stat().st_mode) == 0o600
        assert private.read_bytes() == original
        if len(paths) == 1:
            source.unlink()
            source.write_bytes(b"tampered")
        output = f"1\t(none)\tnmap\t4\t{name}\n" if "-qp" in argv else "RSA signature: OK\n"
        return subprocess.CompletedProcess(argv, int(fail and "-K" in argv), output, "failure" if fail else "")

    with (
        patch.object(verifier, "RPM_BIN", rpm),
        patch.object(verifier, "_verify_fedora_key", return_value="test key"),
        patch.object(verifier.subprocess, "run", side_effect=run),
    ):
        if fail:
            with pytest.raises(ValueError):
                verifier.verify_srpm_match(manifest, srpm_file=source)
        else:
            result = verifier.verify_srpm_match(manifest, srpm_file=source)
            assert result["srpm_sha256"] == hashlib.sha256(original).hexdigest()
    assert len(paths) == 3 and len(set(paths)) == 1
    assert not paths[0].parent.exists()


def test_stalled_tls_handshake_obeys_deadline():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def server():
        try:
            conn, _ = listener.accept()
            with conn:
                stop.wait(4)
        except OSError:
            pass

    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    start = time.monotonic()
    try:
        with patch.object(http_check, "_resolve", return_value="127.0.0.1"):
            result = http_check.run_http_check("https://example.com/", "GET", timeout_s=1,
                                               _connect_port_override=port)
        elapsed = time.monotonic() - start
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2)
    assert not result["ok"] and result["error"]["code"] == "TIMEOUT", result
    assert elapsed < 1.5
