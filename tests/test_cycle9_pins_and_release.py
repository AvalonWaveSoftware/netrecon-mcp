"""Cycle 9 tests for SEC I8-M1, SEC I8-L3, SEC I8-L2, and the release tag gate."""

import hashlib
import importlib.util
import io
import os
import shlex
import subprocess
import sys
import tarfile
import urllib.error
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('cycle9_pins', ROOT / 'scripts/verify_action_pins.py')
pins = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pins)

SHA = 'a' * 40
SHA_B = 'b' * 40
GH_URL = 'https://github.com/cli/cli/releases/download/v2.102.0/gh_2.102.0_linux_amd64.tar.gz'
GH_SHA256 = 'bb766f710eef8ede859c18578c72c327597cd4c8a85b06001b1f3843c6019386'


def setup_online(monkeypatch, responses, tag_sha=SHA):
    output = f'{tag_sha}\trefs/tags/v1.0.0\n'
    monkeypatch.setattr(
        pins.subprocess,
        'run',
        lambda *a, **kw: subprocess.CompletedProcess(a, 0, output, ''),
    )
    calls = []

    def fake_fetch(url, headers=None):
        calls.append(url)
        if url in responses:
            entry = responses[url]
            if isinstance(entry, Exception):
                raise entry
            if isinstance(entry, tuple):
                return entry
            return 200, entry.encode('utf-8')
        if 'api.github.com/repos/' in url and '/commits/' in url:
            commit_sha = url.rsplit('/', 1)[-1]
            return 200, ('{"sha":"' + commit_sha + '"}').encode('utf-8')
        raise urllib.error.HTTPError(url, 404, 'Not Found', {}, None)

    monkeypatch.setattr(pins, 'fetch', fake_fetch)
    return calls


def make_alias_dag_yaml(levels=16):
    lines = ['jobs:', '  a0: &a0 [x, x]']
    for i in range(1, levels):
        lines.append(f'  a{i}: &a{i} [*a{i - 1}, *a{i - 1}]')
    return '\n'.join(lines) + '\n'


# ---------------------------------------------------------------------------
# SEC I8-M1: Recursive inspection of pinned reusable workflows (remote/local)
# ---------------------------------------------------------------------------


def test_remote_reusable_workflow_unpinned_nested_step_fails_closed(tmp_path, monkeypatch):
    (tmp_path / 'caller.yml').write_text(
        f'jobs:\n  call:\n    uses: owner/repo/.github/workflows/ci.yml@{SHA} # v1.0.0\n',
        encoding='utf-8',
    )
    wf_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/ci.yml'
    calls = setup_online(
        monkeypatch,
        {
            wf_url: (
                'jobs:\n'
                '  build:\n'
                '    runs-on: ubuntu-24.04\n'
                '    steps:\n'
                '      - uses: evil/action@main\n'
            )
        },
    )
    assert not pins.check(tmp_path, online=True)
    assert wf_url in calls
    errors, _, _, transitive = pins.verify_online(
        'owner/repo/.github/workflows/ci.yml', SHA, 'v1.0.0'
    )
    assert any('mutable transitive ref: evil/action@main' in err for err in errors)
    assert 'evil/action@main' in transitive


def test_remote_reusable_workflow_recursive_job_and_step_inspection(monkeypatch):
    root_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/root.yml'
    sub_url = f'https://raw.githubusercontent.com/other/repo/{SHA_B}/.github/workflows/sub.yml'
    local_wf_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/helper.yml'
    comp_url = f'https://raw.githubusercontent.com/third/action/{SHA}/action.yml'
    leaf_url = f'https://raw.githubusercontent.com/fourth/leaf/{SHA}/action.yml'
    responses = {
        root_url: (
            'jobs:\n'
            f'  call_remote:\n    uses: other/repo/.github/workflows/sub.yml@{SHA_B}\n'
            '  call_local:\n    uses: ./.github/workflows/helper.yml\n'
        ),
        sub_url: (
            'jobs:\n'
            '  run:\n'
            '    runs-on: ubuntu-24.04\n'
            '    steps:\n'
            f'      - uses: third/action@{SHA}\n'
        ),
        local_wf_url: (
            'jobs:\n'
            '  helper:\n'
            '    runs-on: ubuntu-24.04\n'
            '    steps:\n'
            '      - run: echo ok\n'
        ),
        comp_url: f'runs:\n  using: composite\n  steps:\n    - uses: fourth/leaf@{SHA}\n',
        leaf_url: 'runs:\n  using: node20\n  main: dist/index.js\n',
    }
    calls = setup_online(monkeypatch, responses)
    errors, _, _, transitive = pins.verify_online(
        'owner/repo/.github/workflows/root.yml', SHA, 'v1.0.0'
    )
    assert not errors
    for expected_url in (root_url, sub_url, local_wf_url, comp_url, leaf_url):
        assert expected_url in calls
    assert f'https://api.github.com/repos/other/repo/commits/{SHA_B}' in calls
    assert f'https://api.github.com/repos/third/action/commits/{SHA}' in calls
    assert f'https://api.github.com/repos/fourth/leaf/commits/{SHA}' in calls
    assert f'other/repo/.github/workflows/sub.yml@{SHA_B}' in transitive
    assert './.github/workflows/helper.yml' in transitive
    assert f'third/action@{SHA}' in transitive
    assert f'fourth/leaf@{SHA}' in transitive

    # Mutating nested reusable workflow to reference an unpinned workflow must fail closed.
    responses[sub_url] = 'jobs:\n  bad:\n    uses: bad/repo/.github/workflows/x.yml@v1\n'
    setup_online(monkeypatch, responses)
    errors, _, _, _ = pins.verify_online('owner/repo/.github/workflows/root.yml', SHA, 'v1.0.0')
    assert any('mutable transitive ref: bad/repo/.github/workflows/x.yml@v1' in e for e in errors)


def test_remote_reusable_workflow_unreachable_fails_closed(monkeypatch):
    setup_online(monkeypatch, {})
    errors, _, _, _ = pins.verify_online(
        'owner/repo/.github/workflows/missing.yml', SHA, 'v1.0.0'
    )
    assert any('reusable workflow lookup or parsing failed' in err for err in errors)


def test_remote_reusable_workflow_cycles_fail_closed(monkeypatch):
    a_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/a.yml'
    b_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/b.yml'
    setup_online(
        monkeypatch,
        {
            a_url: 'jobs:\n  call_b:\n    uses: ./.github/workflows/b.yml\n',
            b_url: f'jobs:\n  call_a:\n    uses: owner/repo/.github/workflows/a.yml@{SHA}\n',
        },
    )
    errors, _, _, _ = pins.verify_online('owner/repo/.github/workflows/a.yml', SHA, 'v1.0.0')
    assert any('cycle' in err for err in errors)

    setup_online(
        monkeypatch,
        {a_url: 'jobs:\n  self_call:\n    uses: ./.github/workflows/a.yml\n'},
    )
    errors, _, _, _ = pins.verify_online('owner/repo/.github/workflows/a.yml', SHA, 'v1.0.0')
    assert any('cycle' in err for err in errors)


def test_remote_reusable_workflow_preserves_case_in_visited_set(monkeypatch):
    root_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/root.yml'
    upper_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/Safe.yml'
    lower_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/safe.yml'
    calls = setup_online(
        monkeypatch,
        {
            root_url: (
                'jobs:\n'
                '  first:\n    uses: ./.github/workflows/Safe.yml\n'
                '  second:\n    uses: ./.github/workflows/safe.yml\n'
            ),
            upper_url: 'jobs:\n  ok:\n    steps:\n      - run: echo ok\n',
            lower_url: 'jobs:\n  bad:\n    steps:\n      - uses: evil/action@v1\n',
        },
    )
    errors, _, _, _ = pins.verify_online('owner/repo/.github/workflows/root.yml', SHA, 'v1.0.0')
    assert upper_url in calls
    assert lower_url in calls
    assert any('mutable transitive ref: evil/action@v1' in err for err in errors)


def test_remote_reusable_workflow_diamond_dag_reuses_visited_cleanly(monkeypatch):
    root_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/root.yml'
    left_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/left.yml'
    right_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/right.yml'
    shared_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/shared.yml'
    calls = setup_online(
        monkeypatch,
        {
            root_url: (
                'jobs:\n'
                '  l:\n    uses: ./.github/workflows/left.yml\n'
                '  r:\n    uses: ./.github/workflows/right.yml\n'
            ),
            left_url: 'jobs:\n  s:\n    uses: ./.github/workflows/shared.yml\n',
            right_url: 'jobs:\n  s:\n    uses: ./.github/workflows/shared.yml\n',
            shared_url: 'jobs:\n  ok:\n    steps:\n      - run: echo shared\n',
        },
    )
    errors, _, _, _ = pins.verify_online('owner/repo/.github/workflows/root.yml', SHA, 'v1.0.0')
    assert not errors
    assert calls.count(shared_url) == 1


def test_remote_reusable_workflow_depth_and_request_bounds(monkeypatch):
    responses = {}
    for i in range(7):
        url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/w{i}.yml'
        responses[url] = f'jobs:\n  next:\n    uses: ./.github/workflows/w{i + 1}.yml\n'
    setup_online(monkeypatch, responses)
    errors, _, _, _ = pins.verify_online('owner/repo/.github/workflows/w0.yml', SHA, 'v1.0.0')
    assert any('nesting exceeds 5' in err for err in errors)

    # Request-count budget bound
    monkeypatch.setattr(pins, 'MAX_REMOTE_REQUESTS', 3)
    errors, _, _, _ = pins.verify_online('owner/repo/.github/workflows/w0.yml', SHA, 'v1.0.0')
    assert any('request budget exceeded' in err for err in errors)


def test_local_reusable_workflow_inspection_and_bounds(tmp_path, monkeypatch):
    wf_dir = tmp_path / '.github' / 'workflows'
    wf_dir.mkdir(parents=True)
    (wf_dir / 'caller.yml').write_text(
        'jobs:\n  call:\n    uses: ./.github/workflows/sub.yml\n',
        encoding='utf-8',
    )
    # 1. Missing target workflow fails closed
    assert not pins.check(wf_dir, online=False, allow_unverified=True)

    # 2. Unpinned nested action inside local reusable workflow fails closed
    (wf_dir / 'sub.yml').write_text(
        'jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n',
        encoding='utf-8',
    )
    assert not pins.check(wf_dir, online=False, allow_unverified=True)

    # 3. Pinned nested action passes when verified online
    action_url = f'https://raw.githubusercontent.com/actions/checkout/{SHA}/action.yml'
    (wf_dir / 'sub.yml').write_text(
        f'jobs:\n  build:\n    steps:\n      - uses: actions/checkout@{SHA} # v1.0.0\n',
        encoding='utf-8',
    )
    calls = setup_online(
        monkeypatch,
        {action_url: 'runs:\n  using: node20\n  main: dist/index.js\n'},
    )
    assert pins.check(wf_dir, online=True)
    assert action_url in calls

    # 4. Local reusable workflow cycle fails closed
    (wf_dir / 'sub.yml').write_text(
        'jobs:\n  loop:\n    uses: ./.github/workflows/caller.yml\n',
        encoding='utf-8',
    )
    assert not pins.check(wf_dir, online=False, allow_unverified=True)
    errors, _ = pins.verify_local_reusable_workflow(
        './.github/workflows/sub.yml', tmp_path, caller_rel='.github/workflows/caller.yml'
    )
    assert any('cycle' in err for err in errors)

    # 5. Path traversal and symlink escape fail closed
    (wf_dir / 'sub.yml').write_text(
        'jobs:\n  escape:\n    uses: ./.github/workflows/../evil.yml\n',
        encoding='utf-8',
    )
    assert not pins.check(wf_dir, online=False, allow_unverified=True)

    outside = tmp_path / 'outside.yml'
    outside.write_text('jobs:\n  ok:\n    steps:\n      - run: echo hi\n', encoding='utf-8')
    link = wf_dir / 'link.yml'
    link.symlink_to(outside)
    errors, _ = pins.verify_local_reusable_workflow('./.github/workflows/link.yml', tmp_path)
    assert any('symlink' in err for err in errors)

    # 6. Local reusable workflow depth bound (> 5) fails closed
    link.unlink()
    for i in range(7):
        (wf_dir / f'd{i}.yml').write_text(
            f'jobs:\n  next:\n    uses: ./.github/workflows/d{i + 1}.yml\n',
            encoding='utf-8',
        )
    errors, _ = pins.verify_local_reusable_workflow('./.github/workflows/d0.yml', tmp_path)
    assert any('nesting exceeds 5' in err for err in errors)


def test_shared_workflow_and_action_reached_beyond_depth_limit_fails_closed(tmp_path, monkeypatch):
    # 1. Remote reusable workflow first visited at depth 1, then reached again at depth 6 (> 5)
    remote_wf_responses = {
        f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/w0.yml': (
            'jobs:\n'
            '  shallow:\n    uses: ./.github/workflows/shared.yml\n'
            '  deep:\n    uses: ./.github/workflows/w1.yml\n'
        ),
        f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/shared.yml': (
            'jobs:\n  ok:\n    steps:\n      - run: echo shared\n'
        ),
    }
    for i in range(1, 5):
        url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/w{i}.yml'
        remote_wf_responses[url] = f'jobs:\n  next:\n    uses: ./.github/workflows/w{i + 1}.yml\n'
    remote_wf_responses[
        f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/w5.yml'
    ] = 'jobs:\n  deep_shared:\n    uses: ./.github/workflows/shared.yml\n'
    setup_online(monkeypatch, remote_wf_responses)
    errors, _, _, _ = pins.verify_online('owner/repo/.github/workflows/w0.yml', SHA, 'v1.0.0')
    assert any('reusable workflow nesting exceeds 5' in err for err in errors)

    # 2. Remote composite action first visited at depth 1, then reached again at depth 6 (> 5)
    remote_act_responses = {
        f'https://raw.githubusercontent.com/owner/repo/{SHA}/action.yml': (
            'runs:\n  using: composite\n  steps:\n    - uses: ./shared\n    - uses: ./c1\n'
        ),
        f'https://raw.githubusercontent.com/owner/repo/{SHA}/shared/action.yml': (
            'runs:\n  using: node20\n  main: dist/index.js\n'
        ),
    }
    for i in range(1, 5):
        url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/c{i}/action.yml'
        remote_act_responses[url] = (
            f'runs:\n  using: composite\n  steps:\n    - uses: ./c{i + 1}\n'
        )
    remote_act_responses[f'https://raw.githubusercontent.com/owner/repo/{SHA}/c5/action.yml'] = (
        'runs:\n  using: composite\n  steps:\n    - uses: ./shared\n'
    )
    setup_online(monkeypatch, remote_act_responses)
    errors, _, _, _ = pins.verify_online('owner/repo', SHA, 'v1.0.0')
    assert any('composite action nesting exceeds 5' in err for err in errors)

    # 3. Local reusable workflow first visited at depth 2, then reached again at depth 6 (> 5)
    wf_dir = tmp_path / '.github' / 'workflows'
    wf_dir.mkdir(parents=True)
    (wf_dir / 'shared.yml').write_text(
        'jobs:\n  ok:\n    steps:\n      - run: echo shared\n',
        encoding='utf-8',
    )
    (wf_dir / 'w1.yml').write_text(
        'jobs:\n'
        '  shallow:\n    uses: ./.github/workflows/shared.yml\n'
        '  deep:\n    uses: ./.github/workflows/w2.yml\n',
        encoding='utf-8',
    )
    for i in range(2, 5):
        (wf_dir / f'w{i}.yml').write_text(
            f'jobs:\n  next:\n    uses: ./.github/workflows/w{i + 1}.yml\n',
            encoding='utf-8',
        )
    (wf_dir / 'w5.yml').write_text(
        'jobs:\n  deep_shared:\n    uses: ./.github/workflows/shared.yml\n',
        encoding='utf-8',
    )
    errors, _ = pins.verify_local_reusable_workflow('./.github/workflows/w1.yml', tmp_path)
    assert any('reusable workflow nesting exceeds 5' in err for err in errors)

    # 4. Local composite action first visited at depth 2, then reached again at depth 6 (> 5)
    actions_dir = tmp_path / 'actions'
    (actions_dir / 'shared').mkdir(parents=True)
    (actions_dir / 'shared' / 'action.yml').write_text(
        'runs:\n  using: node20\n  main: dist/index.js\n',
        encoding='utf-8',
    )
    for i in range(1, 4):
        (actions_dir / f'c{i}').mkdir(parents=True)
        (actions_dir / f'c{i}' / 'action.yml').write_text(
            f'runs:\n  using: composite\n  steps:\n    - uses: ./actions/c{i + 1}\n',
            encoding='utf-8',
        )
    (actions_dir / 'c4').mkdir(parents=True)
    (actions_dir / 'c4' / 'action.yml').write_text(
        'runs:\n  using: composite\n  steps:\n    - uses: ./actions/shared\n',
        encoding='utf-8',
    )
    (wf_dir / 'w_act.yml').write_text(
        'jobs:\n  run:\n    steps:\n      - uses: ./actions/shared\n      - uses: ./actions/c1\n',
        encoding='utf-8',
    )
    errors, _ = pins.verify_local_reusable_workflow('./.github/workflows/w_act.yml', tmp_path)
    assert any('composite action nesting exceeds 5' in err for err in errors)


def test_fetch_and_verify_online_bound_remote_response_bytes(monkeypatch):
    assert pins.MAX_REMOTE_BYTES == 2 * 1024 * 1024

    class FakeResponse:
        def __init__(self, payload, status=200):
            self.status = status
            self._stream = io.BytesIO(payload)
            self.read_args = []

        def read(self, amt=-1):
            self.read_args.append(amt)
            return self._stream.read(amt)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    # 1. Exact MAX_REMOTE_BYTES payload succeeds and reads a bounded amount
    exact_payload = b'a' * pins.MAX_REMOTE_BYTES
    exact_resp = FakeResponse(exact_payload)
    monkeypatch.setattr(pins.urllib.request, 'urlopen', lambda req, timeout=30: exact_resp)
    status, data = pins.fetch('https://example.test/exact.yml')
    assert status == 200
    assert data == exact_payload
    assert exact_resp.read_args == [pins.MAX_REMOTE_BYTES + 1]

    # 2. Oversized payload raises ValueError after reading at most MAX_REMOTE_BYTES + 1 bytes
    oversized_resp = FakeResponse(b'x' * (pins.MAX_REMOTE_BYTES + 100))
    monkeypatch.setattr(pins.urllib.request, 'urlopen', lambda req, timeout=30: oversized_resp)
    with pytest.raises(ValueError, match='exceeds'):
        pins.fetch('https://example.test/oversized.yml')
    assert oversized_resp.read_args == [pins.MAX_REMOTE_BYTES + 1]

    # 3. End-to-end verify_online fails closed before decoding/parsing YAML
    monkeypatch.setattr(
        pins.subprocess,
        'run',
        lambda *a, **kw: subprocess.CompletedProcess(a, 0, f'{SHA}\trefs/tags/v1.0.0\n', ''),
    )
    monkeypatch.setattr(
        pins.yaml,
        'compose',
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError('YAML compose called on oversized body')),
    )
    monkeypatch.setattr(
        pins.yaml,
        'safe_load',
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError('YAML safe_load called on oversized body')),
    )

    def fake_urlopen(request, timeout=30):
        url = request.full_url
        if 'api.github.com/repos/' in url and '/commits/' in url:
            return FakeResponse(('{"sha":"' + SHA + '"}').encode('utf-8'))
        return FakeResponse(b'x' * (pins.MAX_REMOTE_BYTES + 100))

    monkeypatch.setattr(pins.urllib.request, 'urlopen', fake_urlopen)

    wf_errors, _, _, _ = pins.verify_online(
        'owner/repo/.github/workflows/big.yml', SHA, 'v1.0.0'
    )
    assert any('exceeds' in err for err in wf_errors)

    act_errors, _, _, _ = pins.verify_online('owner/repo', SHA, 'v1.0.0')
    assert any('exceeds' in err for err in act_errors)


# ---------------------------------------------------------------------------
# SEC I8-L3: YAML node traversal budget against acyclic alias DAG blowup
# ---------------------------------------------------------------------------


def test_yaml_node_budget_blocks_acyclic_alias_dag():
    dag_yaml = make_alias_dag_yaml(levels=16)
    root = yaml.compose(dag_yaml, Loader=yaml.SafeLoader)
    with pytest.raises(ValueError, match='budget exceeded'):
        list(pins.uses_nodes(root))
    with pytest.raises(ValueError, match='budget exceeded'):
        pins.bounded_yaml(dag_yaml)


def test_check_and_reusable_workflow_fail_closed_on_yaml_node_budget(tmp_path, monkeypatch):
    dag_yaml = make_alias_dag_yaml(levels=16)
    (tmp_path / 'bomb.yml').write_text(dag_yaml, encoding='utf-8')
    assert not pins.check(tmp_path, online=False, allow_unverified=True)

    wf_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/bomb.yml'
    setup_online(monkeypatch, {wf_url: dag_yaml})
    errors, _, _, _ = pins.verify_online('owner/repo/.github/workflows/bomb.yml', SHA, 'v1.0.0')
    assert any('budget exceeded' in err for err in errors)


# ---------------------------------------------------------------------------
# SEC I8-L2: Pinned gh CLI v2.102.0 with SHA-256 + >= 2.68.0 version check
# ---------------------------------------------------------------------------


def _release_workflow():
    return yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8'))


def _step_run(workflow, job_name, step_name):
    return next(
        step['run']
        for step in workflow['jobs'][job_name]['steps']
        if step.get('name') == step_name
    )


def test_release_workflow_pins_and_verifies_gh_cli():
    workflow = _release_workflow()
    job = workflow['jobs']['push-sign-attest-verify']
    assert job['environment'] == 'release'
    run = _step_run(
        workflow, 'push-sign-attest-verify', 'Verify key-based and keyless Cosign signatures'
    )
    assert GH_URL in run
    assert GH_SHA256 in run
    assert 'sha256sum -c -' in run
    assert 'gh_2.102.0_linux_amd64/bin/gh' in run
    assert 'mktemp -d' in run
    assert 'chmod 0700' in run
    assert '(2, 68, 0)' in run
    assert 'cosign verify --key deploy/cosign.pub' in run
    assert 'cosign verify --certificate-identity-regexp' in run
    attest_lines = [line.strip() for line in run.splitlines() if 'attestation verify' in line]
    assert len(attest_lines) == 4
    assert all(line.startswith('"${GH_BIN}" attestation verify ') for line in attest_lines)
    assert not any(line.startswith('gh attestation verify') for line in attest_lines)
    assert all('--source-ref "${GITHUB_REF_VAL}"' in line for line in attest_lines)
    assert sum('--bundle-from-oci' in line for line in attest_lines) == 2


def _make_fake_gh_tarball(path, version_output):
    gh_script = (
        '#!/bin/sh\n'
        'if [ "$1" = "--version" ]; then\n'
        f'  printf "%s\\n" "{version_output}"\n'
        '  exit 0\n'
        'fi\n'
        'printf "%s %s\\n" "$0" "$*" >> "${GH_CALLS_LOG}"\n'
        'exit 0\n'
    ).encode('utf-8')
    with tarfile.open(path, 'w:gz') as tf:
        info = tarfile.TarInfo('gh_2.102.0_linux_amd64/bin/gh')
        info.size = len(gh_script)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(gh_script))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _install_gh_test_shims(tmp_path):
    bin_dir = tmp_path / 'bin'
    scripts_dir = tmp_path / 'scripts'
    bin_dir.mkdir()
    scripts_dir.mkdir()

    def write_wrapper(name, py_body):
        py_file = scripts_dir / f'{name}.py'
        py_file.write_text(py_body, encoding='utf-8')
        wrapper = bin_dir / name
        wrapper.write_text(
            f'#!/bin/sh\nexec "${{TEST_PYTHON}}" "{py_file}" "$@"\n',
            encoding='utf-8',
        )
        wrapper.chmod(0o755)

    (bin_dir / 'python3').symlink_to(sys.executable)
    cosign = bin_dir / 'cosign'
    cosign.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
    cosign.chmod(0o755)
    unpinned_gh = bin_dir / 'gh'
    unpinned_gh.write_text('#!/bin/sh\necho "unpinned gh invoked" >&2\nexit 99\n', encoding='utf-8')
    unpinned_gh.chmod(0o755)

    write_wrapper(
        'curl',
        (
            'import os, shutil, sys\n'
            'args = sys.argv[1:]\n'
            'out = args[args.index("--output") + 1]\n'
            'assert args[-1] == os.environ["EXPECTED_GH_URL"], args[-1]\n'
            'shutil.copyfile(os.environ["FAKE_TARBALL"], out)\n'
        ),
    )
    write_wrapper(
        'sha256sum',
        (
            'import hashlib, sys\n'
            'from pathlib import Path\n'
            'assert sys.argv[1:] == ["-c", "-"]\n'
            'for line in sys.stdin:\n'
            '    line = line.strip()\n'
            '    if not line:\n'
            '        continue\n'
            '    expected, filepath = line.split(None, 1)\n'
            '    actual = hashlib.sha256(Path(filepath).read_bytes()).hexdigest()\n'
            '    if actual != expected:\n'
            '        raise SystemExit(1)\n'
        ),
    )
    write_wrapper(
        'tar',
        (
            'import sys, tarfile\n'
            'from pathlib import Path\n'
            'args = sys.argv[1:]\n'
            'archive = args[args.index("-xzf") + 1]\n'
            'dest = Path(args[args.index("-C") + 1])\n'
            'member = args[-1]\n'
            'assert member == "gh_2.102.0_linux_amd64/bin/gh"\n'
            'with tarfile.open(archive, "r:gz") as tf:\n'
            '    data = tf.extractfile(member).read()\n'
            'target = dest / member\n'
            'target.parent.mkdir(parents=True, exist_ok=True)\n'
            'target.write_bytes(data)\n'
            'target.chmod(0o755)\n'
        ),
    )
    return bin_dir


def test_release_gh_verification_executes_and_enforces_checksum_and_version(tmp_path):
    workflow = _release_workflow()
    real_run = _step_run(
        workflow, 'push-sign-attest-verify', 'Verify key-based and keyless Cosign signatures'
    )
    assert '/usr/bin/python3 -I -S' in real_run
    real_run = real_run.replace('/usr/bin/python3', shlex.quote(sys.executable))
    bin_dir = _install_gh_test_shims(tmp_path)
    work_tmp = tmp_path / 'tmp'
    work_tmp.mkdir()
    calls_log = tmp_path / 'gh_calls.log'

    def run_step(script, tarball_path):
        if calls_log.exists():
            calls_log.unlink()
        env = os.environ | {
            'PATH': str(bin_dir) + os.pathsep + os.environ['PATH'],
            'TMPDIR': str(work_tmp),
            'TEST_PYTHON': sys.executable,
            'EXPECTED_GH_URL': GH_URL,
            'FAKE_TARBALL': str(tarball_path),
            'GH_CALLS_LOG': str(calls_log),
            'IMAGE_REPO': 'ghcr.io/avalonwavesoftware/netrecon-mcp',
            'IMAGE_DIGEST': 'sha256:' + '0' * 64,
            'GITHUB_REF_VAL': 'refs/tags/v0.1.0-rc.1',
            'GH_TOKEN': 'dummy-token',
        }
        return subprocess.run(
            ['/bin/bash', '-eo', 'pipefail', '-c', script],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )

    # 1. Checksum mismatch against pinned SHA-256 fails closed
    bad_tar = tmp_path / 'gh_ok.tar.gz'
    ok_sha = _make_fake_gh_tarball(bad_tar, 'gh version 2.102.0 (2026-01-01)')
    res = run_step(real_run, bad_tar)
    assert res.returncode != 0
    assert not calls_log.exists()
    assert not list(work_tmp.iterdir())

    # 2. Version below 2.68.0 fails closed
    low_tar = tmp_path / 'gh_low.tar.gz'
    low_sha = _make_fake_gh_tarball(low_tar, 'gh version 2.67.9 (2025-02-01)')
    res = run_step(real_run.replace(GH_SHA256, low_sha), low_tar)
    assert res.returncode != 0
    assert 'below required' in res.stderr
    assert not calls_log.exists()

    # 3. Unparseable gh version output fails closed
    garbage_tar = tmp_path / 'gh_garbage.tar.gz'
    garbage_sha = _make_fake_gh_tarball(garbage_tar, 'gh version dev-unknown')
    res = run_step(real_run.replace(GH_SHA256, garbage_sha), garbage_tar)
    assert res.returncode != 0
    assert 'Unable to parse' in res.stderr
    assert not calls_log.exists()

    # 4. Valid checksum and >= 2.68.0 version invokes exact pinned binary 4 times and cleans up
    res = run_step(real_run.replace(GH_SHA256, ok_sha), bad_tar)
    assert res.returncode == 0, res.stderr
    invocations = calls_log.read_text(encoding='utf-8').splitlines()
    assert len(invocations) == 4
    assert all(
        'gh_2.102.0_linux_amd64/bin/gh attestation verify ' in line for line in invocations
    )
    assert not list(work_tmp.iterdir())


# ---------------------------------------------------------------------------
# Release tag gate (Steering Item #1)
# ---------------------------------------------------------------------------


def _run_release_tag_meta_step(tmp_path, ref_name, pyproject_version, ref_type='tag'):
    workflow = _release_workflow()
    script = _step_run(workflow, 'build', 'Validate protected release tag and version match')
    assert '/usr/bin/python3 -I -S' in script
    script = script.replace('/usr/bin/python3', shlex.quote(sys.executable))
    work_dir = tmp_path / 'repo'
    work_dir.mkdir(exist_ok=True)
    (work_dir / 'pyproject.toml').write_text(
        f'[project]\nname = "netrecon-mcp"\nversion = "{pyproject_version}"\n',
        encoding='utf-8',
    )
    gh_output = tmp_path / 'github_output.txt'
    gh_output.write_text('', encoding='utf-8')
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir(exist_ok=True)
    py_link = bin_dir / 'python3'
    if not py_link.exists():
        py_link.symlink_to(sys.executable)
    env = os.environ | {
        'PATH': str(bin_dir) + os.pathsep + os.environ['PATH'],
        'REF_TYPE': ref_type,
        'REF_NAME': ref_name,
        'GITHUB_SHA_VAL': SHA,
        'GITHUB_OUTPUT': str(gh_output),
    }
    res = subprocess.run(
        ['/bin/bash', '-eo', 'pipefail', '-c', script],
        cwd=work_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    outputs = dict(
        line.split('=', 1)
        for line in gh_output.read_text(encoding='utf-8').splitlines()
        if '=' in line
    )
    return res, outputs


@pytest.mark.parametrize(
    ('tag', 'expected_version', 'pyproject_version'),
    [
        ('v0.1.0', '0.1.0', '0.1.0'),
        ('v0.1.0-rc.1', '0.1.0-rc.1', '0.1.0rc1'),
        ('v1.2.3-rc.12', '1.2.3-rc.12', '1.2.3rc12'),
    ],
)
def test_release_tag_gate_accepts_valid_tags_and_maps_pep440(
    tmp_path, tag, expected_version, pyproject_version
):
    res, outputs = _run_release_tag_meta_step(tmp_path, tag, pyproject_version)
    assert res.returncode == 0, res.stderr
    assert outputs['version'] == expected_version
    assert f'v{outputs["version"]}' == tag

    # Mismatched pyproject.toml version and non-tag ref_type must fail closed
    bad_res, _ = _run_release_tag_meta_step(tmp_path, tag, '9.9.9')
    assert bad_res.returncode != 0
    branch_res, _ = _run_release_tag_meta_step(
        tmp_path, tag, pyproject_version, ref_type='branch'
    )
    assert branch_res.returncode != 0


@pytest.mark.parametrize(
    'bad_tag',
    [
        'v0.1.0-rc',
        'v0.1.0-rc.0',
        'v0.1.0-rc.01',
        'v0.1.0-beta.1',
        'v0.1.0+build1',
        '0.1.0',
        'v0.1.0-rc.1.extra',
        'v0.1.0-rc1',
        'v01.1.0',
        'v0.01.0-rc.1',
        'v0.1.00',
    ],
)
def test_release_tag_gate_rejects_invalid_tags(tmp_path, bad_tag):
    res, _ = _run_release_tag_meta_step(tmp_path, bad_tag, '0.1.0rc1')
    assert res.returncode != 0


def test_release_tag_regex_guards_across_all_jobs_and_rules_intact():
    workflow = _release_workflow()
    expected_refs_regex = (
        r'^refs/tags/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$'
    )
    guard_steps = [
        ('push-sign-attest-verify', 'Guard release tag and main ancestry'),
        ('push-sign-attest-verify', 'Verify key-based and keyless Cosign signatures'),
        ('tag-and-release', 'Guard release tag and main ancestry'),
    ]
    for job_name, step_name in guard_steps:
        run = _step_run(workflow, job_name, step_name)
        assert f"TAG_REGEX='{expected_refs_regex}'" in run

    # Verify the bash TAG_REGEX accepts valid refs and rejects invalid refs
    valid_refs = ['refs/tags/v0.1.0', 'refs/tags/v0.1.0-rc.1', 'refs/tags/v1.2.3-rc.12']
    invalid_refs = [
        'refs/tags/v0.1.0-rc',
        'refs/tags/v0.1.0-rc.0',
        'refs/tags/v0.1.0-rc.01',
        'refs/tags/v0.1.0-beta.1',
        'refs/tags/v0.1.0+build1',
        'refs/tags/0.1.0',
        'refs/tags/v0.1.0-rc.1.extra',
        'refs/tags/v0.1.0-rc1',
        'refs/tags/v01.1.0',
        'refs/tags/v0.01.0-rc.1',
        'refs/tags/v0.1.00',
    ]
    check_cmd = f"TAG_REGEX='{expected_refs_regex}'; [[ \"$1\" =~ ${{TAG_REGEX}} ]]"
    for ref in valid_refs:
        res = subprocess.run(['bash', '-c', check_cmd, '_', ref], check=False)
        assert res.returncode == 0, ref
    for ref in invalid_refs:
        res = subprocess.run(['bash', '-c', check_cmd, '_', ref], check=False)
        assert res.returncode != 0, ref

    # Verify main-only ancestry check and protected release Environment are untouched
    for job_name in ('push-sign-attest-verify', 'tag-and-release'):
        job = workflow['jobs'][job_name]
        assert job['environment'] == 'release'
        assert job['if'] == "startsWith(github.ref, 'refs/tags/v')"
        guard_run = _step_run(workflow, job_name, 'Guard release tag and main ancestry')
        assert 'git fetch --no-tags origin main' in guard_run
        assert 'git merge-base --is-ancestor "${GITHUB_SHA_VAL}" origin/main' in guard_run

    # Verify ci.yml image version assertion matches 0.1.0-rc.1
    ci_text = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert '"org.opencontainers.image.version": "0.1.0-rc.1"' in ci_text
