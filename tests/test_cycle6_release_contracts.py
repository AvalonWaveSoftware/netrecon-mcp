"""Release workflow and action pin security contracts."""
import importlib.util
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/release.yml'
spec = importlib.util.spec_from_file_location('verify_action_pins', ROOT / 'scripts/verify_action_pins.py')
pins = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pins)


def workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))


def named(job, name):
    return next(step for step in job['steps'] if step.get('name') == name)


def test_release_retains_internal_oci_archive_without_offline_asset():
    text = WORKFLOW.read_text(encoding='utf-8')
    for removed in ('netrecon-mcp-offline.ociarchive', 'offline-sha256',
                    'offline_sha256', 'OFFLINE_SHA256', 'netrecon-mcp-offline-archive'):
        assert removed not in text
    jobs = workflow()['jobs']
    build = jobs['build']
    push = jobs['push-sign-attest-verify']
    assert 'dist/netrecon-mcp-oci.tar' in named(build, 'Save OCI archive')['run']
    assert named(build, 'Generate SPDX SBOM from OCI archive')['with']['image'] == 'oci-archive:dist/netrecon-mcp-oci.tar'
    assert 'oci-archive:dist/netrecon-mcp-oci.tar' in named(push, 'Push verified image by digest')['run']


def test_workflow_action_pins():
    assert pins.check(ROOT / '.github/workflows', allow_unverified=True)
    assert 'actions/attest-sbom@bd218ad0dbcb3e146bd073d1d9c6d78e08aa8a0b # v2.4.0' in WORKFLOW.read_text()


@pytest.mark.parametrize('line', [
    'uses: actions/checkout@' + 'a' * 40,
    'uses: actions/checkout@abcd # v1.2.3',
    'uses: actions/checkout@' + 'z' * 40 + ' # v1.2.3',
])
def test_bad_pins_fail_closed(tmp_path, line):
    (tmp_path / 'test.yml').write_text('jobs:\n  test:\n    steps:\n      - ' + line + '\n')
    assert not pins.check(tmp_path, allow_unverified=True)


def test_release_order_permissions_and_secrets():
    data = workflow()
    assert data['permissions'] == {}
    jobs = data['jobs']
    assert jobs['build']['permissions'] == {'contents': 'read'}
    push = jobs['push-sign-attest-verify']
    tag = jobs['tag-and-release']
    assert push['permissions'] == {'contents': 'read', 'packages': 'write', 'id-token': 'write', 'attestations': 'write'}
    assert tag['permissions'] == {'contents': 'write', 'packages': 'write'}
    assert tag['needs'] == ['build', 'push-sign-attest-verify']
    for job in (push, tag):
        assert job['environment'] == 'release'
        assert job['if'] == "startsWith(github.ref, 'refs/tags/v')"
    steps = push['steps']
    names = [step.get('name') for step in steps]
    assert names.index('Validate release public key') < names.index('Push verified image by digest')
    assert names.index('Push verified image by digest') < names.index('Sign container image with Cosign release key') < names.index('Attest SLSA build provenance') < names.index('Verify key-based and keyless Cosign signatures')
    push_run = named(push, 'Push verified image by digest')['run']
    assert '"docker://${IMAGE_REPO}@${OCI_DIGEST}"' in push_run
    assert '"docker://${IMAGE_REPO}:${VERSION}"' not in '\n'.join(s.get('run', '') for s in steps)
    verify = named(push, 'Verify key-based and keyless Cosign signatures')
    assert verify['env']['GH_TOKEN'] == '${{ secrets.GITHUB_TOKEN }}'
    assert 'cosign verify-attestation' not in verify['run']
    for predicate in ('https://slsa.dev/provenance/v1', 'https://spdx.dev/Document/v2.3'):
        assert any('"${GH_BIN}" attestation verify' in line and '--predicate-type ' + predicate in line
                   and '--repo AvalonWaveSoftware/netrecon-mcp' in line
                   and '--signer-workflow AvalonWaveSoftware/netrecon-mcp/.github/workflows/release.yml' in line
                   for line in verify['run'].splitlines())
    assert 'cosign verify --key deploy/cosign.pub' in verify['run']
    assert 'cosign verify --certificate-identity-regexp' in verify['run']
    assert '"docker://${IMAGE_REPO}:${VERSION}"' in named(tag, 'Apply public version tag')['run']
    assert all('skopeo copy' not in s.get('run', '') for s in tag['steps'][names_in_tag(tag, 'Apply public version tag') + 1:])
    for job in jobs.values():
        for step in job['steps']:
            assert '${{' not in step.get('run', '')
            for secret in ('COSIGN_PRIVATE_KEY', 'COSIGN_PASSWORD'):
                if secret in str(step):
                    assert step.get('name') == 'Sign container image with Cosign release key'
                    assert step['env'][secret] == '${{ secrets.' + secret + ' }}'
                    assert secret not in step['run'].replace('env://COSIGN_PRIVATE_KEY', '')


def names_in_tag(job, name):
    return [step.get('name') for step in job['steps']].index(name)


def test_cosign_version_and_checksum():
    job = workflow()['jobs']['push-sign-attest-verify']
    steps = job['steps']
    index = names_in_tag(job, 'Install Cosign')
    assert steps[index]['with']['cosign-release'] == 'v2.4.3'
    assert 'caaad125acef1cb81d58dcdc454a1e429d09a750d1e9e2b3ed1aed8964454708' in steps[index + 1]['run']


def test_public_key_validation(tmp_path):
    script = named(workflow()['jobs']['push-sign-attest-verify'], 'Validate release public key')['run']
    key = tmp_path / 'deploy/cosign.pub'
    key.parent.mkdir()
    def accepts():
        return subprocess.run(['/bin/bash', '-e', '-c', script], cwd=tmp_path, capture_output=True, check=False).returncode == 0
    key.write_text('-----BEGIN PUBLIC KEY-----\nPLACEHOLDER-TEST-PUBLIC-KEY-DO-NOT-USE-IN-PRODUCTION\nREPLACE-WITH-APPROVED-CUSTODIAN-COSIGN-PUBLIC-KEY\n-----END PUBLIC KEY-----\n')
    assert not accepts()
    key.write_text('-----BEGIN PUBLIC KEY-----\ninvalid\n-----END PUBLIC KEY-----\n')
    assert not accepts()
    private = tmp_path / 'private.pem'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', str(private)], check=True, capture_output=True)
    subprocess.run(['openssl', 'pkey', '-in', str(private), '-pubout', '-out', str(key)], check=True, capture_output=True)
    assert accepts()
