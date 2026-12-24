"""Regression coverage for build l infrastructure remediation."""
import importlib.util
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def test_deployment_mount_and_boot_contract():
    """T-L-01 / SR-DEPLOY / V-BOOT: QA-K-B1, QA-K-B2, QA-K-M1, QA-K-M3, QA-K-M7, NR-K-M9, NR-L-L1, NR-L-L4, DS-0026."""
    bu_text = (ROOT / 'deploy/fcos/netrecon-mcp.bu').read_text()
    bu = yaml.safe_load(bu_text)
    admin = next(u for u in bu['passwd']['users'] if u['name'] == 'admin')
    assert admin['groups'] == ['sudo']
    assert 'password_hash' not in admin
    audit_dropin = next(
        f for f in bu['storage']['files'] if f['path'] == '/etc/sudoers.d/99-netrecon-audit'
    )
    assert audit_dropin['mode'] == 0o440
    assert audit_dropin['overwrite'] is True
    assert audit_dropin['user'] == {'name': 'root'}
    assert audit_dropin['group'] == {'name': 'root'}
    assert audit_dropin['contents']['inline'] == (
        'Defaults use_pty\n'
        'Defaults log_output\n'
        'Defaults logfile="/var/log/sudo.log"\n'
    )
    container = (ROOT / 'Containerfile').read_text()
    for item in ('mkdir -p /run/secrets && chmod 0555 /run/secrets',
                 'touch /run/secrets/netrecon_mcp_bearer_token && chmod 0444',
                 'chown 0:0 /run/secrets /run/secrets/netrecon_mcp_bearer_token',
                 'HEALTHCHECK is intentionally omitted'):
        assert item in container
    for unit in ('netrecon-mcp.container', 'netrecon-mcp-host.container'):
        text = (ROOT / 'deploy' / unit).read_text()
        assert 'StartLimitBurst=10' in text
        assert '/var/lib/containers/storage/secrets' not in text
        assert not any(line.startswith('Secret=') for line in text.splitlines())
        assert f'ConditionPathExists=|/etc/containers/systemd/{unit}.d/10-static-token.conf' in text
        service = unit.removesuffix('.container')
        assert f'ConditionPathExists=|/etc/systemd/system/{service}.service.d/oauth.conf' in text


def test_configuration_and_documentation():
    """T-L-02 / SR-DEPLOY / V-DOC: QA-K-M3, NR-K-M9, QA-K-M4, QA-K-M5, QA-K-L1, QA-K-L3, QA-K-L4."""
    for name in ('netrecon-mcp.container', 'netrecon-mcp-host.container'):
        unit = (ROOT / 'deploy' / name).read_text()
        for var in ('MCP_ALLOWED_HOSTS', 'MCP_TOKEN_FILE'):
            assert unit.index('PodmanArgs=--env=' + var) > unit.index('Environment=' + var + '=')
    readme = (ROOT / 'README.md').read_text()
    for item in ('butane --strict --pretty', 'sudo systemctl status netrecon-mcp.service',
                 'sudo systemctl reset-failed netrecon-mcp.service', 'ghcr\\.io',
                 'sudo grep -Fxq', 'Environment="MCP_TOKEN_FILE="', 'http_check',
                 'GET /.well-known/oauth-protected-resource'):
        assert item in readme
    assert '/etc/containers/keys/netrecon-mcp-cosign.pub' not in (ROOT / 'deploy/cosign.pub').read_text()
    assert 'PYTHONPATH=/app/src' not in (ROOT / 'Containerfile').read_text()


def test_duplicate_mapping_rejected():
    """T-L-03 / SR-SUPPLY / V-PARSE: NR-K-M8 rejects duplicate jobs."""
    pins = load_script('verify_action_pins')
    with pytest.raises(yaml.YAMLError, match='duplicate mapping key'):
        pins.bounded_yaml('jobs:\n  a: {}\njobs:\n  b: {}\n')


def test_shared_local_subtree_depth(tmp_path):
    """T-L-04 / SR-SUPPLY / V-DEPTH: NR-K-M7 rejects a shared deep subtree."""
    pins = load_script('verify_action_pins')
    workflows = tmp_path / '.github/workflows'
    workflows.mkdir(parents=True)
    def write(name, refs):
        (workflows / (name + '.yml')).write_text('jobs:\n' + ''.join(
            f'  j{i}:\n    uses: ./.github/workflows/{ref}.yml\n' for i, ref in enumerate(refs))
            if refs else 'jobs: {}\n')
    write('root', ['shared', 'a'])
    write('a', ['b'])
    write('b', ['shared'])
    write('shared', ['leaf'])
    write('leaf', [])
    errors, _ = pins.verify_local_reusable_workflow('./.github/workflows/root.yml', tmp_path, max_depth=4)
    assert any('nesting exceeds' in error for error in errors)


def test_remote_budget_counts_git(monkeypatch):
    """T-L-05 / SR-SUPPLY / V-BUDGET: NR-K-L4 counts ls-remote."""
    pins = load_script('verify_action_pins')
    calls = []
    monkeypatch.setattr(pins.subprocess, 'run', lambda *a, **k: calls.append(a) or subprocess.CompletedProcess(a, 0, '', ''))
    errors, *_ = pins.verify_online('owner/repo', 'a' * 40, 'v1.0.0', max_requests=1)
    assert len(calls) == 1
    assert any('request budget exceeded' in error for error in errors)


def test_srpm_signature_cannot_be_skipped():
    """NR-L-H1: SRPM signature verification has no command-line or API opt-out."""
    import inspect

    verifier = load_script('verify_srpm_and_licenses')
    parser = verifier.build_arg_parser()
    assert '--skip-srpm-signature' not in parser.format_help()
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(['--skip-srpm-signature'])
    assert exc.value.code == 2
    assert 'skip_signature' not in inspect.signature(verifier.verify_srpm_match).parameters


def test_shared_remote_subtree_depth():
    """T-L-08 / SR-SUPPLY / V-DEPTH: NR-K-M7 applies depth to remote cached actions."""
    pins = load_script('verify_action_pins')
    sha = 'a' * 40
    graph = {'root': ['shared', 'a'], 'a': ['b'], 'b': ['shared'],
             'shared': ['leaf'], 'leaf': []}
    def fetch(url, headers=None):
        name = url.split('/')[-2]
        steps = ''.join(f'  - uses: ./actions/{child}\n' for child in graph[name])
        return 200, ('runs:\n  using: composite\n' + ('  steps:\n' + steps if steps else '  steps: []\n')).encode()
    errors = []
    pins._inspect_remote('owner/repo/actions/root', sha, 0, {}, {('owner/repo', sha)},
                         {}, set(), errors, [], fetch, 3)
    assert any('nesting exceeds' in error for error in errors)


def test_nr_l_l2_nr_k_i2_containerfile_token_default_and_python_flags():
    """T-M-01 / SR-HARDEN-01 / V-27: NR-L-L2, NR-K-I2, and MCP_TOKEN_FILE default in Containerfile."""
    container = (ROOT / 'Containerfile').read_text()
    assert 'MCP_TOKEN_FILE=/run/secrets/netrecon_mcp_bearer_token' in container
    assert 'PYTHONDONTWRITEBYTECODE' not in container
    assert 'PYTHONUNBUFFERED' not in container
    assert 'ENTRYPOINT ["/usr/bin/python3", "-I", "-u", "-B", "-m", "netrecon_mcp"]' in container


def test_qa_k_m3_nr_k_m9_nr_l_l1_static_bearer_dropin_and_oauth_zero_edit():
    """T-M-02 / SR-AUTH-01 / V-BOOT: QA-K-M3, NR-K-M9, NR-L-L1 static-Bearer drop-in provisioning and zero-edit OAuth."""
    readme = (ROOT / 'README.md').read_text()
    assert 'no edits to the base Quadlet are required' in readme
    assert 'remove the `Secret=` line' not in readme
    for snippet in (
        'sudo podman secret create netrecon_mcp_bearer_token -',
        '/etc/containers/systemd/netrecon-mcp.container.d/10-static-token.conf',
        'sudo install -o root -g root -m 0600 /dev/null /etc/containers/systemd/netrecon-mcp.container.d/10-static-token.conf',
        '"[Container]"',
        '"Secret=netrecon_mcp_bearer_token,type=mount,target=/run/secrets/netrecon_mcp_bearer_token,uid=10001,gid=10001,mode=0400"',
        'sudo systemctl daemon-reload',
        'sudo systemctl start netrecon-mcp.service',
    ):
        assert snippet in readme
    bu_text = (ROOT / 'deploy/fcos/netrecon-mcp.bu').read_text()
    assert '/var/lib/containers/storage/secrets' not in bu_text
    assert 'Secret=netrecon_mcp_bearer_token' not in bu_text
    assert 'ConditionPathExists=|/etc/containers/systemd/netrecon-mcp.container.d/10-static-token.conf' in bu_text


def test_nr_l_l3_readme_rpms_error_codes_and_secret_standardization():
    """T-M-03 / SR-DOC-01 / V-DOC: NR-L-L3, QA-K-M4, NR-K-L3, J9-I1 README accuracy and secret naming."""
    readme = (ROOT / 'README.md').read_text()
    lines = readme.splitlines()
    for rpm in ('python3-cryptography', 'python3-jwt+crypto', 'python3-httpx'):
        assert rpm in lines[2]
    assert 'RESOLUTION_FAILED' in readme
    assert 'NR-K-L7' in readme
    assert 'TARGET_DENIED' in readme
    assert 'netrecon_token' not in readme
    assert '| `MCP_TOKEN_FILE` | `/run/secrets/netrecon_mcp_bearer_token` |' in readme
