"""Cycle 7 release and action pin verification contracts."""
import importlib.util
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('cycle7_pins', ROOT / 'scripts/verify_action_pins.py')
pins = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pins)
SHA = 'a' * 40


def test_release_and_ci_contracts():
    release_text = (ROOT / '.github/workflows/release.yml').read_text()
    release = yaml.safe_load(release_text)
    push = release['jobs']['push-sign-attest-verify']
    step = next(s for s in push['steps'] if s.get('name') == 'Verify key-based and keyless Cosign signatures')
    assert 'cosign verify-attestation' not in release_text
    assert step['env']['GH_TOKEN'] == '${{ secrets.GITHUB_TOKEN }}'
    assert 'cosign verify --key deploy/cosign.pub' in step['run']
    assert 'cosign verify --certificate-identity-regexp' in step['run']
    for predicate in ('https://slsa.dev/provenance/v1', 'https://spdx.dev/Document/v2.3'):
        assert any('"${GH_BIN}" attestation verify "oci://${IMAGE_REPO}@${IMAGE_DIGEST}"' in line
                   and '--repo AvalonWaveSoftware/netrecon-mcp' in line
                   and '--signer-workflow AvalonWaveSoftware/netrecon-mcp/.github/workflows/release.yml' in line
                   and '--predicate-type ' + predicate in line for line in step['run'].splitlines())
    assert all('${{' not in s.get('run', '') for job in release['jobs'].values() for s in job['steps'])
    assert 'push-sign-attest-verify' in release['jobs']['tag-and-release']['needs']
    assert 'actions/attest-sbom@bd218ad0dbcb3e146bd073d1d9c6d78e08aa8a0b # v2.4.0' in release_text
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']
    assert project['dependencies'] == ['mcp>=1.26.0,<2', 'uvicorn>=0.30', 'cryptography>=42.0',
                                       'PyJWT[crypto]>=2.8,<3', 'httpx>=0.27']
    assert 'PyYAML==6.0.3' in project['optional-dependencies']['dev']
    ci = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())
    steps = ci['jobs']['test-and-lint']['steps']
    assert any('"${pythonLocation}/bin/python3" -I -m pip install -e ".[dev]"' in s.get('run', '') for s in steps)
    verify = next(s for s in steps if 'verify_action_pins.py --online' in s.get('run', ''))
    assert verify['env']['GITHUB_TOKEN'] == '${{ secrets.GITHUB_TOKEN }}'


def test_ci_python_interpreters_are_absolute():
    text = (ROOT / '.github/workflows/ci.yml').read_text()
    assert not re.search(r'(?<![/\w])python3\s', text)
    steps = yaml.safe_load(text)['jobs']['test-and-lint']['steps']
    runs = '\n'.join(step.get('run', '') for step in steps)
    assert '"${pythonLocation}/bin/python3" -I -m pip install --upgrade pip' in runs
    assert '"${pythonLocation}/bin/python3" -I -m pip install -e ".[dev]"' in runs
    assert '"${pythonLocation}/bin/python3" -I scripts/verify_action_pins.py --online' in runs


@pytest.mark.parametrize('args,code', [([], 2), (['--offline'], 2), (['--allow-unverified'], 0)])
def test_offline(args, code):
    result = subprocess.run([sys.executable, str(ROOT / 'scripts/verify_action_pins.py'), *args],
                            text=True, capture_output=True, check=False)
    assert result.returncode == code
    assert 'UNVERIFIED ' in result.stdout
    assert 'OK ' not in result.stdout


def test_structural_yaml_catches_nested_multiline(tmp_path, capsys):
    (tmp_path / 'workflow.yml').write_text(
        f'jobs:\n  example:\n    steps:\n      - uses: owner/repo@{SHA} # v1.2.3\n'
        '      - nested:\n          uses: >-\n            owner/repo@main\n')
    assert not pins.check(tmp_path, allow_unverified=True)
    output = capsys.readouterr().out
    assert 'UNVERIFIED' in output and 'FAIL' in output and 'owner/repo@main' in output


@pytest.mark.parametrize('case', ['success', 'mutable', 'api', 'mismatch'])
def test_online_evidence_and_failures(tmp_path, monkeypatch, capsys, case):
    workflow_dir = tmp_path / '.github/workflows'
    workflow_dir.mkdir(parents=True)
    (workflow_dir / 'workflow.yml').write_text(f'jobs:\n  job:\n    steps:\n      - uses: owner/repo@{SHA} # v1.2.3\n')
    monkeypatch.setattr(pins, 'ROOT', tmp_path)
    monkeypatch.setattr(sys, 'argv', ['verify_action_pins.py', '--online'])
    resolved = 'b' * 40 if case == 'mismatch' else SHA
    output = f'{"c" * 40}\trefs/tags/v1.2.3\n{resolved}\trefs/tags/v1.2.3^{{}}\n'
    monkeypatch.setattr(pins.subprocess, 'run', lambda *a, **kw: subprocess.CompletedProcess(a, 0, output, ''))
    monkeypatch.setenv('GITHUB_TOKEN', 'test-token')
    def fetch(url, headers=None):
        if 'api.github.com' in url:
            assert headers['Authorization'] == 'Bearer test-token'
            return (403 if case == 'api' else 200), ('{"sha": "' + SHA + '"}').encode()
        if '/other/action/' in url:
            return 200, b'runs:\n  using: composite\n  steps:\n    - run: echo ok\n      shell: bash\n'
        ref = 'other/action@main' if case == 'mutable' else 'other/action@' + 'd' * 40
        return 200, f'runs:\n  using: composite\n  steps:\n    - uses: {ref}\n'.encode()
    monkeypatch.setattr(pins, 'fetch', fetch)
    assert pins.main() == (0 if case == 'success' else 2)
    evidence = capsys.readouterr().out
    assert f'peeled={resolved}' in evidence
    assert f'commits_api={403 if case == "api" else 200}' in evidence
    assert 'transitive=other/action@' in evidence
    assert ('OK ' if case == 'success' else 'FAIL ') in evidence
