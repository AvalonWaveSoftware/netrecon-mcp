"""Cycle 8 regression tests for NR-H7-L5 (CWE-367) and NR-H7-L6 (CWE-459)."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "cycle8_srpm_verifier", ROOT / "scripts" / "verify_srpm_and_licenses.py"
)
assert SPEC is not None and SPEC.loader is not None
verifier = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = verifier
SPEC.loader.exec_module(verifier)

SRPM = "nmap-7.92-11.fc44.src.rpm"
HEADER = f"1\t(none)\tnmap\t4\t{SRPM}"


def _rpm_response(header: str = HEADER, digest_rc: int = 0):
    def _run(argv, **kwargs):
        if "--import" in argv:
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "--checksig" in argv:
            return subprocess.CompletedProcess(argv, 0, "RSA signature: OK\n", "")
        if "-K" in argv:
            stderr = "bad digest" if digest_rc else ""
            return subprocess.CompletedProcess(argv, digest_rc, "", stderr)
        output = header if "%{SOURCEPACKAGE}" in argv[3] else SRPM
        return subprocess.CompletedProcess(argv, 0, output + "\n", "")

    return _run


@pytest.fixture
def compliance_bundle(tmp_path: Path):
    manifest = tmp_path / "rpm-manifest.txt"
    manifest.write_text(f"nmap-4:7.92-11.fc44.x86_64\t{SRPM}\tMIT\n", encoding="utf-8")

    notice = tmp_path / "NOTICE"
    notice.write_text("Distribution notice paragraph.\n", encoding="utf-8")

    third_party = tmp_path / "THIRD-PARTY-LICENSES"
    third_party.write_text(
        "Distribution notice paragraph.\n\nNEVRA\tLICENSE\nnmap-4:7.92-11.fc44.x86_64\tMIT\n",
        encoding="utf-8",
    )

    srpm = tmp_path / SRPM
    srpm.write_bytes(b"nonempty test payload")

    rpm = tmp_path / "rpm"
    rpm.write_text("test executable", encoding="utf-8")
    rpm.chmod(0o700)

    return manifest, third_party, notice, srpm, rpm


def test_main_parses_rpm_manifest_exactly_once(compliance_bundle, capsys):
    """NR-H7-L5: main() reads and parses rpm-manifest once and shares rows."""
    manifest, third_party, notice, srpm, rpm = compliance_bundle

    with (
        patch.object(
            verifier, "parse_rpm_manifest", wraps=verifier.parse_rpm_manifest
        ) as parse_spy,
        patch.object(verifier, "RPM_BIN", rpm),
        patch.object(verifier.subprocess, "run", side_effect=_rpm_response()),
        patch.object(verifier, "_verify_fedora_key", return_value="test key"),
    ):
        rc = verifier.main(
            [
                "--manifest",
                str(manifest),
                "--third-party",
                str(third_party),
                "--notice",
                str(notice),
                "--srpm-file",
                str(srpm),
                "--image-nmap-srpm",
                SRPM,
            ]
        )

    assert rc == 0
    parse_spy.assert_called_once_with(manifest)
    summary = json.loads(capsys.readouterr().out)
    assert summary["status"] == "ok"
    assert summary["licenses_verified"] is True
    assert summary["srpm"]["digest_check_ok"] is True
    assert summary["srpm"]["image_nmap_srpm"] == SRPM


def test_main_invalid_manifest_fails_closed_with_single_parse(tmp_path: Path, capsys):
    """NR-H7-L5: main() does not re-read manifest when initial parsing fails."""
    manifest = tmp_path / "rpm-manifest.txt"
    manifest.write_text("", encoding="utf-8")
    notice = tmp_path / "NOTICE"
    notice.write_text("Distribution notice paragraph.\n", encoding="utf-8")
    third_party = tmp_path / "THIRD-PARTY-LICENSES"
    third_party.write_text("Distribution notice paragraph.\n\nNEVRA\tLICENSE\n", encoding="utf-8")

    with patch.object(
        verifier, "parse_rpm_manifest", wraps=verifier.parse_rpm_manifest
    ) as parse_spy:
        rc = verifier.main(
            [
                "--manifest",
                str(manifest),
                "--third-party",
                str(third_party),
                "--notice",
                str(notice),
            ]
        )

    assert rc == 1
    parse_spy.assert_called_once_with(manifest)
    assert "ERROR:" in capsys.readouterr().err


def test_helpers_use_preparsed_rows_and_preserve_default_parsing(compliance_bundle):
    """NR-H7-L5: verify_* helpers accept manifest_rows and default to parsing when None."""
    manifest, third_party, notice, srpm, rpm = compliance_bundle
    rows = verifier.parse_rpm_manifest(manifest)

    with (
        patch.object(
            verifier, "parse_rpm_manifest", wraps=verifier.parse_rpm_manifest
        ) as parse_spy,
        patch.object(verifier, "RPM_BIN", rpm),
        patch.object(verifier.subprocess, "run", side_effect=_rpm_response()),
        patch.object(verifier, "_verify_fedora_key", return_value="test key"),
    ):
        assert (
            verifier.verify_third_party_licenses(
                manifest, third_party, notice, manifest_rows=rows
            )
            == []
        )
        result = verifier.verify_srpm_match(
            manifest, srpm_file=srpm, image_nmap_srpm=SRPM, manifest_rows=rows
        )
        assert result["digest_check_ok"] is True
        parse_spy.assert_not_called()

        # Backward compatibility: omitting manifest_rows parses manifest_path.
        assert verifier.verify_third_party_licenses(manifest, third_party, notice) == []
        verifier.verify_srpm_match(manifest, srpm_file=srpm, image_nmap_srpm=SRPM)
        assert parse_spy.call_count == 2


def test_snapshot_unlinks_private_file_on_mid_stream_oversize(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """NR-H7-L6: _snapshot_srpm_to_private cleans up private_path on mid-stream oversize."""
    dest_dir = tmp_path / "persistent_dest"
    dest_dir.mkdir()
    srpm = tmp_path / SRPM
    srpm.write_bytes(b"A" * 16)
    private_path = dest_dir / SRPM

    monkeypatch.setattr(verifier, "MAX_SRPM_BYTES", 32)
    monkeypatch.setattr(verifier, "HASH_CHUNK_BYTES", 16)

    real_open = os.open
    created_private = False

    def _open_and_grow(path, flags, *args, **kwargs):
        nonlocal created_private
        fd = real_open(path, flags, *args, **kwargs)
        if Path(path) == private_path:
            created_private = private_path.exists()
            with srpm.open("ab") as growing:
                growing.write(b"B" * 48)
        return fd

    with (
        patch.object(verifier.os, "open", side_effect=_open_and_grow),
        pytest.raises(ValueError, match="exceeds maximum allowed size"),
    ):
        verifier._snapshot_srpm_to_private(srpm, private_path)

    assert created_private is True
    assert not private_path.exists()
    assert list(dest_dir.iterdir()) == []


def test_snapshot_unlinks_private_file_on_mid_read_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """NR-H7-L6: _snapshot_srpm_to_private cleans up private_path on mid-read OSError."""
    dest_dir = tmp_path / "persistent_dest"
    dest_dir.mkdir()
    srpm = tmp_path / SRPM
    srpm.write_bytes(b"X" * 64)
    private_path = dest_dir / SRPM

    monkeypatch.setattr(verifier, "HASH_CHUNK_BYTES", 16)

    real_fdopen = os.fdopen
    chunks_read = 0

    class _FailingReader:
        def __init__(self, inner):
            self._inner = inner

        def __enter__(self):
            self._inner.__enter__()
            return self

        def __exit__(self, exc_type, exc, tb):
            return self._inner.__exit__(exc_type, exc, tb)

        def read(self, size: int = -1) -> bytes:
            nonlocal chunks_read
            chunks_read += 1
            if chunks_read == 1:
                return self._inner.read(size)
            raise OSError("simulated mid-read I/O error")

    def _fdopen_with_failing_reader(fd: int, mode: str = "r", *args, **kwargs):
        handle = real_fdopen(fd, mode, *args, **kwargs)
        if mode == "rb":
            return _FailingReader(handle)
        return handle

    with (
        patch.object(verifier.os, "fdopen", side_effect=_fdopen_with_failing_reader),
        pytest.raises(OSError, match="simulated mid-read I/O error"),
    ):
        verifier._snapshot_srpm_to_private(srpm, private_path)

    assert chunks_read == 2
    assert not private_path.exists()
    assert list(dest_dir.iterdir()) == []


def test_snapshot_does_not_unlink_preexisting_private_file(tmp_path: Path):
    """NR-H7-L6: O_EXCL collision must not remove an already-existing file."""
    dest_dir = tmp_path / "persistent_dest"
    dest_dir.mkdir()
    srpm = tmp_path / SRPM
    srpm.write_bytes(b"payload")
    private_path = dest_dir / SRPM
    private_path.write_bytes(b"preexisting")

    with pytest.raises(FileExistsError):
        verifier._snapshot_srpm_to_private(srpm, private_path)

    assert private_path.exists()
    assert private_path.read_bytes() == b"preexisting"
