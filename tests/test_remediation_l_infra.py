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
    """T-L-01 / SR-DEPLOY / V-BOOT: QA-K-B1, QA-K-B2, QA-K-M1, QA-K-M7, DS-0026."""
    bu = (ROOT / 'deploy/fcos/netrecon-mcp.bu').read_text()
    assert '- wheel\n        - sudo' in bu
    container = (ROOT / 'Containerfile').read_text()
    for item in ('mkdir -p /run/secrets && chmod 0555 /run/secrets',
                 'touch /run/secrets/netrecon_mcp_bearer_token && chmod 0444',
                 'chown 0:0 /run/secrets /run/secrets/netrecon_mcp_bearer_token',
                 'HEALTHCHECK is intentionally omitted'):
        assert item in container
    for unit in ('netrecon-mcp.container', 'netrecon-mcp-host.container'):
        text = (ROOT / 'deploy' / unit).read_text()
        assert 'StartLimitBurst=10' in text
        assert 'ConditionPathExists=|/var/lib/containers/storage/secrets' in text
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


def test_srpm_signature_opt_out_is_explicit():
    """T-L-06 / SR-SUPPLY / V-SIGNATURE: NR-K-L5 offers explicit fixture opt-out."""
    verifier = load_script('verify_srpm_and_licenses')
    args = verifier.build_arg_parser().parse_args(['--skip-srpm-signature'])
    assert args.skip_srpm_signature
    assert not verifier.build_arg_parser().parse_args([]).skip_srpm_signature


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
