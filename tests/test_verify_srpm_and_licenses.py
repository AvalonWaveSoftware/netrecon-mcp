"""Cycle 5 contracts for SRPM verification and image compliance."""

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "cycle5_verifier", ROOT / "scripts" / "verify_srpm_and_licenses.py"
)
assert SPEC is not None and SPEC.loader is not None
verifier = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = verifier
SPEC.loader.exec_module(verifier)

SRPM = "nmap-7.92-11.fc44.src.rpm"
HEADER = f"1\t(none)\tnmap\t4\t{SRPM}"


@pytest.fixture
def inputs(tmp_path):
    manifest = tmp_path / "rpm-manifest.txt"
    manifest.write_text(f"nmap-4:7.92-11.fc44.x86_64\t{SRPM}\tMIT\n")
    srpm = tmp_path / SRPM
    srpm.write_bytes(b"nonempty test payload")
    rpm = tmp_path / "rpm"
    rpm.write_text("test executable")
    rpm.chmod(0o700)
    with patch.object(verifier, "_verify_fedora_key", return_value="fixture key"):
        yield manifest, srpm, rpm


def rpm_response(header=HEADER, digest_rc=0):
    def run(argv, **kwargs):
        if "-K" in argv:
            stderr = "bad digest" if digest_rc else ""
            return subprocess.CompletedProcess(argv, digest_rc, "", stderr)
        if "--checksig" in argv:
            return subprocess.CompletedProcess(argv, 0, "Header V4 RSA/SHA256 Signature: OK\n", "")
        output = header if "-qp" in argv else "OK"
        return subprocess.CompletedProcess(argv, 0, output + "\n", "")

    return run


def test_valid_srpm_header_and_digest(inputs):
    manifest, srpm, rpm = inputs
    with patch.object(verifier, "RPM_BIN", rpm), patch.object(
        verifier.subprocess, "run", side_effect=rpm_response()
    ):
        result = verifier.verify_srpm_match(manifest, srpm_file=srpm)
    assert {key: result[key] for key in ("sourcepackage", "sourcerpm", "name", "epoch")} == {
        "sourcepackage": "1",
        "sourcerpm": "(none)",
        "name": "nmap",
        "epoch": "4",
    }
    assert result["digest_check_ok"] is True


@pytest.mark.parametrize(
    "header",
    [
        f"0\t(none)\tnmap\t4\t{SRPM}",
        f"1\tnmap-7.92-11.fc44.src.rpm\tnmap\t4\t{SRPM}",
        f"1\t(none)\tnmap\t0\t{SRPM}",
        f"1\t(none)\tother\t4\t{SRPM}",
        "1\t(none)\tnmap\t4\tnmap-7.93-11.fc44.src.rpm",
    ],
    ids=["binary-sourcepackage", "binary-sourcerpm", "epoch", "name", "nevra"],
)
def test_rejects_mismatched_srpm_header(inputs, header):
    manifest, srpm, rpm = inputs
    with (
        patch.object(verifier, "RPM_BIN", rpm),
        patch.object(verifier.subprocess, "run", side_effect=rpm_response(header)),
        pytest.raises(ValueError),
    ):
        verifier.verify_srpm_match(manifest, srpm_file=srpm)


def test_rejects_corrupted_srpm_payload(inputs):
    manifest, srpm, rpm = inputs
    with (
        patch.object(verifier, "RPM_BIN", rpm),
        patch.object(verifier.subprocess, "run", side_effect=rpm_response(digest_rc=1)),
        pytest.raises(ValueError),
    ):
        verifier.verify_srpm_match(manifest, srpm_file=srpm)


@pytest.mark.parametrize("missing", [True, False], ids=["missing", "not-executable"])
def test_unavailable_rpm_fails_closed(inputs, tmp_path, missing, capsys):
    manifest, srpm, rpm = inputs
    if missing:
        rpm.unlink()
    else:
        rpm.chmod(0o600)
    notice = tmp_path / "NOTICE"
    notice.write_text("Distribution notice.\n")
    licenses = tmp_path / "THIRD-PARTY-LICENSES"
    licenses.write_text("Distribution notice.\n\nNEVRA\tLICENSE\nnmap-4:7.92-11.fc44.x86_64\tMIT\n")
    with patch.object(verifier, "RPM_BIN", rpm), patch.object(verifier.subprocess, "run") as run:
        with pytest.raises(RuntimeError):
            verifier.verify_srpm_match(manifest, srpm_file=srpm)
        assert verifier.main([
            "--manifest", str(manifest), "--third-party", str(licenses),
            "--notice", str(notice), "--srpm-file", str(srpm),
        ]) != 0
    run.assert_not_called()
    assert "ERROR:" in capsys.readouterr().err


def test_rpm_commands_use_absolute_executable_and_option_terminators(inputs):
    manifest, srpm, rpm = inputs
    with patch.object(verifier, "RPM_BIN", rpm), patch.object(
        verifier.subprocess, "run", side_effect=rpm_response()
    ) as run:
        verifier.verify_srpm_match(manifest, srpm_file=srpm)
    commands = [call.args[0] for call in run.call_args_list]
    assert len(commands) == 4
    assert commands[0][0] == str(verifier.RPMKEYS_BIN)
    assert "--import" in commands[0]
    assert "--checksig" in commands[1]
    assert "-qp" in commands[2]
    assert commands[3][1:3] == ["-K", "--nosignature"]
    for command in commands[1:]:
        assert command[0] == str(rpm)
        assert command[-2] == "--"
        assert Path(command[-1]).name == srpm.name
        assert Path(command[-1]) != srpm


@pytest.mark.parametrize("operation", ["read", "hash"])
def test_regular_file_opens_are_nonblocking_and_nofollow(tmp_path, operation):
    path = tmp_path / "file"
    path.write_text("content")
    original_open = os.open
    with patch.object(verifier.os, "open", wraps=original_open) as open_mock:
        if operation == "read":
            verifier._read_regular_text_file(path, label="test")
        else:
            verifier._sha256_regular_file(path, label="test")
    open_mock.assert_called_once()
    flags = open_mock.call_args.args[1]
    assert flags & os.O_ACCMODE == os.O_RDONLY
    assert flags & os.O_NOFOLLOW == os.O_NOFOLLOW
    assert flags & os.O_NONBLOCK == os.O_NONBLOCK


def test_ci_permissions_and_image_compliance_contract():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert re.search(r"(?m)^permissions:\s*\{\}\s*$", workflow)
    jobs_match = re.search(r"(?ms)^jobs:\s*\n(.*)\Z", workflow)
    assert jobs_match
    jobs = dict(re.findall(r"(?ms)^  ([\w-]+):\s*\n(.*?)(?=^  [\w-]+:|\Z)", jobs_match[1]))
    assert set(jobs) == {"test-and-lint", "build-and-verify-image"}
    for job in jobs.values():
        permissions = re.search(r"(?m)^    permissions:\s*\n((?:^      .*\n)+)", job)
        assert permissions
        assert permissions[1].strip() == "contents: read"
    build = jobs["build-and-verify-image"]
    assert re.search(
        r'(?s)for f in .*?/app/licenses/THIRD-PARTY-LICENSES.*?do\s+test -s "\$f"',
        build,
    )
    assert re.search(
        r"(?m)^\s*podman run .* /app/rpm-manifest\.txt > .*image-rpm-manifest\.txt", build
    )
    assert re.search(r"(?m)^\s*diff -u rpm-manifest\.txt .*image-rpm-manifest\.txt", build)
    assert "scripts/verify_srpm_and_licenses.py" in build


def test_container_license_label_matches_manifest_inventory():
    containerfile = (ROOT / "Containerfile").read_text()
    match = re.search(r'org\.opencontainers\.image\.licenses="([^"]+)"', containerfile)
    assert match
    label = match[1]
    manifest = ROOT / "rpm-manifest.txt"
    assert label == verifier.format_oci_licenses_label(manifest)
    terms = verifier.validate_oci_licenses_expression(label)
    assert " AND ".join(terms) == label


def test_license_exceptions_are_paired_with_license_ids():
    label = verifier.format_oci_licenses_label(ROOT / "rpm-manifest.txt")
    terms = verifier.validate_oci_licenses_expression(label)
    assert "GPL-2.0-only WITH Classpath-exception-2.0" in terms
    assert "GPL-3.0-or-later WITH GCC-exception-3.1" in terms
    for term in terms:
        parts = term.split()
        for index, part in enumerate(parts):
            if part in verifier.KNOWN_SPDX_EXCEPTIONS:
                assert len(parts) == 3 and index == 2 and parts[1] == "WITH"
                assert parts[0] not in verifier.KNOWN_SPDX_EXCEPTIONS


def test_manifest_legacy_tokens_are_documented_and_normalized():
    label = verifier.format_oci_licenses_label(ROOT / "rpm-manifest.txt")
    tokens = set(re.findall(r"[A-Za-z0-9][A-Za-z0-9.+:-]*", label))
    assert not tokens.intersection({"pubkey", "LGPLv2+", "ClassPath-exception-2.0"})
    assert verifier.NON_SPDX_TOKEN_MAP == {
        "LGPLv2+": "LGPL-2.0-or-later",
        "ClassPath-exception-2.0": "Classpath-exception-2.0",
    }
    assert "pubkey" in verifier.IGNORED_NON_LICENSE_TOKENS
    assert "NON_SPDX_TOKEN_MAP" in verifier.extract_spdx_licenses_from_manifest.__doc__
    assert "IGNORED_NON_LICENSE_TOKENS" in verifier.extract_spdx_licenses_from_manifest.__doc__


@pytest.mark.parametrize(
    "expression",
    ["TotallyFakeLicense-99", "GCC-exception-3.1", "MIT WITH MIT", "WITH GCC-exception-3.1"],
)
def test_invalid_license_expressions_fail_closed(tmp_path, expression):
    manifest = tmp_path / "manifest.txt"
    manifest.write_text(f"package-1-1.x86_64\tpackage-1-1.src.rpm\t{expression}\n")
    with pytest.raises(ValueError):
        verifier.extract_spdx_licenses_from_manifest(manifest)
    with pytest.raises(ValueError):
        verifier.validate_oci_licenses_expression(expression)


def test_or_expressions_are_preserved_not_flattened(tmp_path):
    manifest = tmp_path / "manifest.txt"
    manifest.write_text("package-1-1.x86_64\tpackage-1-1.src.rpm\tBSD-3-Clause OR GPL-2.0-only\n")
    label = verifier.format_oci_licenses_label(manifest)
    terms = verifier.validate_oci_licenses_expression(label)
    assert "(BSD-3-Clause OR GPL-2.0-only)" in terms
    assert "GPL-2.0-only" not in terms
    containerfile = (ROOT / "Containerfile").read_text()
    match = re.search(r'org\.opencontainers\.image\.licenses="([^"]+)"', containerfile)
    assert match
    container_terms = verifier.validate_oci_licenses_expression(match[1])
    assert any(term.startswith("(") and " OR " in term for term in container_terms)
    assert " AND ".join(container_terms) == match[1]


def test_pubkey_exemption_scoped_strictly_to_gpg_pubkey_pseudo_package(tmp_path):
    manifest = tmp_path / "manifest.txt"
    manifest.write_text("gpg-pubkey-1-1\t(none)\tpubkey\npackage-1-1\tp.src.rpm\tMIT\n")
    assert verifier.extract_spdx_licenses_from_manifest(manifest) == ["BSD-3-Clause", "MIT"]
    for row in (
        "gpg-pubkey-1-1\t(none)\tpubkey OR MIT",
        "package-1-1\tp.src.rpm\tpubkey OR MIT",
        "package-1-1\tp.src.rpm\tpubkey",
    ):
        manifest.write_text(row + "\n")
        with pytest.raises(ValueError):
            verifier.extract_spdx_licenses_from_manifest(manifest)


def test_fedora_srpm_signature_required_with_host_key(inputs):
    """T-L-07 / SR-SUPPLY / V-SIGNATURE: NR-K-L5 rejects unsigned packages."""
    manifest, srpm, rpm = inputs
    def unsigned(argv, **kwargs):
        result = rpm_response()(argv, **kwargs)
        if "--checksig" in argv:
            result.stdout = "digests OK"
        return result
    with patch.object(verifier, "RPM_BIN", rpm), patch.object(verifier.subprocess, "run", side_effect=unsigned) as run:
        with pytest.raises(ValueError, match="signature missing"):
            verifier.verify_srpm_match(manifest, srpm_file=srpm)
        assert not any("-qp" in call.args[0] for call in run.call_args_list)


def test_nr_l_h1_ubuntu_cli_key_and_signature(inputs, tmp_path):
    """NR-L-H1 / T-L-08 / SR-SUPPLY / V-SIGNATURE: Explicit key works on Ubuntu."""
    manifest, srpm, rpm = inputs
    key = tmp_path / "fedora.asc"
    key.write_text("fixture key")
    notice = tmp_path / "NOTICE"
    notice.write_text("Distribution notice.\n")
    licenses = tmp_path / "THIRD-PARTY-LICENSES"
    licenses.write_text("Distribution notice.\n\nNEVRA\tLICENSE\nnmap-4:7.92-11.fc44.x86_64\tMIT\n")
    with patch.object(verifier, "RPM_BIN", rpm), patch.object(verifier.subprocess, "run", side_effect=rpm_response()) as run:
        assert verifier.main(["--manifest", str(manifest), "--third-party", str(licenses),
                              "--notice", str(notice), "--srpm-file", str(srpm),
                              "--gpg-key", str(key)]) == 0
        verifier._verify_fedora_key.assert_called_once_with(key)
        assert [next(x for x in ("--import", "--checksig", "-qp", "-K") if x in c.args[0])
                for c in run.call_args_list] == ["--import", "--checksig", "-qp", "-K"]


def test_nr_l_h1_wrong_fingerprint_stops_before_rpm(tmp_path):
    """NR-L-H1 / T-L-09 / SR-SUPPLY / V-SIGNATURE: Wrong key cannot run RPM."""
    import base64
    manifest = tmp_path / "manifest"
    manifest.write_text(f"nmap-4:7.92-11.fc44.x86_64\t{SRPM}\tMIT\n")
    srpm = tmp_path / SRPM
    srpm.write_bytes(b"fixture")
    rpm = tmp_path / "rpm"
    rpm.write_text("fixture")
    rpm.chmod(0o700)
    key = tmp_path / "key"
    key.write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" +
                   base64.b64encode(b"\xc6\x06\x04abcde").decode() +
                   "\n-----END PGP PUBLIC KEY BLOCK-----\n")
    with patch.object(verifier, "RPM_BIN", rpm), patch.object(verifier.subprocess, "run") as run:
        with pytest.raises(ValueError, match="fingerprint mismatch"):
            verifier.verify_srpm_match(manifest, srpm_file=srpm, gpg_key=key)
        run.assert_not_called()


def test_nr_l_h1_failed_checksig_stops_before_query(inputs):
    """NR-L-H1 / T-L-10 / SR-SUPPLY / V-SIGNATURE: Bad signature prevents query."""
    manifest, srpm, rpm = inputs
    def response(argv, **kwargs):
        if "--checksig" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "bad signature")
        return rpm_response()(argv, **kwargs)
    with patch.object(verifier, "RPM_BIN", rpm), patch.object(verifier.subprocess, "run", side_effect=response) as run:
        with pytest.raises(ValueError, match="bad signature"):
            verifier.verify_srpm_match(manifest, srpm_file=srpm)
        assert not any("-qp" in call.args[0] for call in run.call_args_list)


def test_nr_l_h1_key_packet_validation(tmp_path):
    """NR-L-H1 / T-L-11 / SR-SUPPLY / V-SIGNATURE: Accept one pinned v4 primary only."""
    import base64
    import hashlib

    body = b"\x04synthetic public key"
    packet = b"\xc6" + bytes([len(body)]) + body
    fingerprint = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body,
                               usedforsecurity=False).hexdigest().upper()
    key = tmp_path / "key.asc"
    def write(data):
        key.write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" +
                       base64.b64encode(data).decode() +
                       "\n-----END PGP PUBLIC KEY BLOCK-----\n")
    with patch.object(verifier, "FEDORA_44_PRIMARY_FINGERPRINT", fingerprint):
        write(packet)
        assert verifier._verify_fedora_key(key) == key.read_text()
        for bad in (packet + packet, b"\xce" + packet[1:], b"\xc6\x01\x05", packet[:-1]):
            write(bad)
            with pytest.raises(ValueError):
                verifier._verify_fedora_key(key)
        link = tmp_path / "link.asc"
        link.symlink_to(key)
        with pytest.raises(ValueError, match="symlink"):
            verifier._verify_fedora_key(link)


def test_nr_l_h1_missing_key_fails_closed(tmp_path):
    """NR-L-H1 / T-L-12 / SR-SUPPLY / V-SIGNATURE: Missing keys fail before RPM."""
    manifest = tmp_path / "manifest"
    manifest.write_text(f"nmap-4:7.92-11.fc44.x86_64\t{SRPM}\tMIT\n")
    srpm = tmp_path / SRPM
    srpm.write_bytes(b"fixture")
    rpm = tmp_path / "rpm"
    rpm.write_text("fixture")
    rpm.chmod(0o700)
    with patch.object(verifier, "RPM_BIN", rpm), patch.object(verifier.subprocess, "run") as run:
        with pytest.raises(ValueError, match="Unable to open Fedora GPG key"):
            verifier.verify_srpm_match(manifest, srpm_file=srpm, gpg_key=tmp_path / "missing")
        run.assert_not_called()
