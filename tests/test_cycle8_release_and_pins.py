import importlib.util
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('cycle8_pins', ROOT / 'scripts/verify_action_pins.py')
pins = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pins)
SHA = 'a' * 40


def test_release_attestations_bind_ref_and_both_sources():
    workflow = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text())
    step = next(s for s in workflow['jobs']['push-sign-attest-verify']['steps']
                if s.get('name') == 'Verify key-based and keyless Cosign signatures')
    assert step['env']['GITHUB_REF_VAL'] == '${{ github.ref }}'
    run = step['run']
    assert '${{' not in run
    assert (
        "^refs/tags/v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-rc\\.[1-9][0-9]*)?$"
        in run
    )
    assert run.index('[[ "${GITHUB_REF_VAL}" =~ ${TAG_REGEX} ]]') < run.index(
        '"${GH_BIN}" attestation verify'
    )
    lines = [line for line in run.splitlines() if '"${GH_BIN}" attestation verify' in line]
    assert len(lines) == 4
    assert all('--source-ref "${GITHUB_REF_VAL}"' in line for line in lines)
    for predicate in ('https://slsa.dev/provenance/v1', 'https://spdx.dev/Document/v2.3'):
        matching = [line for line in lines if '--predicate-type ' + predicate in line]
        assert len(matching) == 2
        assert sum('--bundle-from-oci' in line for line in matching) == 1


def setup_online(monkeypatch, metadata):
    output = f'{SHA}\trefs/tags/v1.0.0\n'
    monkeypatch.setattr(pins.subprocess, 'run', lambda *a, **kw: subprocess.CompletedProcess(a, 0, output, ''))
    calls = []
    def fetch(url, headers=None):
        calls.append(url)
        if 'api.github.com' in url:
            return 200, ('{"sha":"' + SHA + '"}').encode()
        if url in metadata:
            return 200, metadata[url].encode()
        return 200, metadata[url.split('/')[3]].encode()
    monkeypatch.setattr(pins, 'fetch', fetch)
    return calls


def test_semantic_composite_yaml(monkeypatch):
    metadata = {'owner': 'runs:\n  using: composite\n  steps:\n    # uses: bad/action@main\n    - run: echo ok\n      shell: bash\n'}
    setup_online(monkeypatch, metadata)
    assert not pins.verify_online('owner/repo', SHA, 'v1.0.0')[0]
    metadata['owner'] += '    - uses: bad/action@main\n'
    assert any('mutable' in error for error in pins.verify_online('owner/repo', SHA, 'v1.0.0')[0])


def test_recursive_composites_and_commit_fail_closed(monkeypatch):
    metadata = {'owner': f'runs:\n  using: composite\n  steps:\n    - uses: second/action@{SHA}\n',
                'second': 'runs:\n  using: composite\n  steps:\n    - uses: third/action@main\n'}
    calls = setup_online(monkeypatch, metadata)
    assert any('mutable' in error for error in pins.verify_online('owner/repo', SHA, 'v1.0.0')[0])
    assert any('/repos/second/action/commits/' in url for url in calls)
    original = pins.fetch
    monkeypatch.setattr(pins, 'fetch', lambda url, headers=None: (403, b'') if '/repos/second/' in url else original(url, headers))
    assert any('non-200' in error for error in pins.verify_online('owner/repo', SHA, 'v1.0.0')[0])


@pytest.mark.parametrize('source', ['runs: &loop\n  using: composite\n  steps: [*loop]\n',
                                    'runs: ' + '[' * 34 + 'x' + ']' * 34])
def test_composite_yaml_bounds(monkeypatch, source):
    setup_online(monkeypatch, {'owner': source})
    assert pins.verify_online('owner/repo', SHA, 'v1.0.0')[0]


def test_reusable_workflow_skips_action_metadata(tmp_path, monkeypatch):
    (tmp_path / 'workflow.yml').write_text(
        f'jobs:\n  job:\n    uses: owner/repo/.github/workflows/ci.yml@{SHA} # v1.0.0\n')
    wf_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/.github/workflows/ci.yml'
    calls = setup_online(
        monkeypatch,
        {wf_url: 'jobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n'},
    )
    assert pins.check(tmp_path, online=True)
    assert any('api.github.com' in url for url in calls)
    assert wf_url in calls
    assert not any(url.endswith(('action.yml', 'action.yaml')) for url in calls)


def test_nested_local_composite_action_recursively_verified(monkeypatch):
    root_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/action.yml'
    sub_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/sub/action.yml'
    third_url = f'https://raw.githubusercontent.com/third/action/{SHA}/action.yml'
    metadata = {
        root_url: 'runs:\n  using: composite\n  steps:\n    - uses: ./sub\n',
        sub_url: 'runs:\n  using: composite\n  steps:\n    - uses: third/action@main\n',
        third_url: 'runs:\n  using: node20\n  main: dist/index.js\n',
    }
    calls = setup_online(monkeypatch, metadata)
    errors, _, _, transitive = pins.verify_online('owner/repo', SHA, 'v1.0.0')
    assert any('mutable' in error for error in errors)
    assert sub_url in calls
    assert './sub' in transitive and 'third/action@main' in transitive

    metadata[sub_url] = f'runs:\n  using: composite\n  steps:\n    - uses: third/action@{SHA}\n'
    calls = setup_online(monkeypatch, metadata)
    errors, _, _, transitive = pins.verify_online('owner/repo', SHA, 'v1.0.0')
    assert not errors
    assert sub_url in calls
    assert third_url in calls
    assert any('/repos/third/action/commits/' in url for url in calls)
    assert './sub' in transitive and f'third/action@{SHA}' in transitive


@pytest.mark.parametrize(
    'bad_ref',
    ['./../evil', './sub/../evil', './sub/..', './..', './sub//nested', './sub\\evil', './/'],
)
def test_nested_local_composite_rejects_path_traversal(monkeypatch, bad_ref):
    root_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/action.yml'
    metadata = {root_url: f"runs:\n  using: composite\n  steps:\n    - uses: '{bad_ref}'\n"}
    calls = setup_online(monkeypatch, metadata)
    errors, _, _, _ = pins.verify_online('owner/repo', SHA, 'v1.0.0')
    assert any('invalid local transitive ref' in error for error in errors)
    assert [url for url in calls if 'raw.githubusercontent.com' in url] == [root_url]


def test_nested_local_composite_cycle_and_depth_bound(monkeypatch):
    root_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/action.yml'
    sub_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/sub/action.yml'
    metadata = {
        root_url: 'runs:\n  using: composite\n  steps:\n    - uses: ./sub\n',
        sub_url: 'runs:\n  using: composite\n  steps:\n    - uses: ./\n',
    }
    setup_online(monkeypatch, metadata)
    errors = pins.verify_online('owner/repo', SHA, 'v1.0.0')[0]
    assert any('composite action cycle detected' in error for error in errors)

    deep = {root_url: 'runs:\n  using: composite\n  steps:\n    - uses: ./s1\n'}
    for i in range(1, 7):
        deep[f'https://raw.githubusercontent.com/owner/repo/{SHA}/s{i}/action.yml'] = (
            f'runs:\n  using: composite\n  steps:\n    - uses: ./s{i + 1}\n'
        )
    setup_online(monkeypatch, deep)
    errors = pins.verify_online('owner/repo', SHA, 'v1.0.0')[0]
    assert any('nesting exceeds 5' in error for error in errors)


def test_nested_local_composite_preserves_subpath_case(monkeypatch):
    root_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/action.yml'
    safe_upper_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/Safe/action.yml'
    safe_lower_url = f'https://raw.githubusercontent.com/owner/repo/{SHA}/safe/action.yml'
    metadata = {
        root_url: 'runs:\n  using: composite\n  steps:\n    - uses: ./Safe\n    - uses: ./safe\n',
        safe_upper_url: 'runs:\n  using: composite\n  steps:\n    - run: echo safe\n      shell: bash\n',
        safe_lower_url: 'runs:\n  using: composite\n  steps:\n    - uses: bad/action@main\n',
    }
    calls = setup_online(monkeypatch, metadata)
    errors, _, _, transitive = pins.verify_online('owner/repo', SHA, 'v1.0.0')
    assert any('mutable' in error and 'bad/action@main' in error for error in errors)
    assert safe_upper_url in calls
    assert safe_lower_url in calls
    assert './Safe' in transitive and './safe' in transitive and 'bad/action@main' in transitive
