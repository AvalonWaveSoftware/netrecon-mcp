#!/usr/bin/env python3
"""Verify workflow action pins against upstream tags, commits and composite actions."""
import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
PIN = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@([0-9a-fA-F]{40})$')
TAG = re.compile(r'#\s*(v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.\-]+)?)\s*$')
LOCAL_SEGMENT = re.compile(r'\A[A-Za-z0-9_.-]+\Z')


def uses_nodes(node):
    """Yield structurally identified uses values, including nested mappings."""
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            if isinstance(key, yaml.ScalarNode) and key.value == 'uses':
                yield value
            else:
                yield from uses_nodes(value)
    elif isinstance(node, yaml.SequenceNode):
        for value in node.value:
            yield from uses_nodes(value)


def bounded_yaml(source):
    """Load YAML and reject recursive aliases and excessive structure depth."""
    data = yaml.safe_load(source)
    active = set()
    checked = {}

    def visit(value, depth):
        if depth > 32:
            raise ValueError('YAML nesting exceeds 32')
        if not isinstance(value, (dict, list)):
            return
        identity = id(value)
        if identity in active:
            raise ValueError('cyclic YAML alias')
        if checked.get(identity, -1) >= depth:
            return
        checked[identity] = depth
        active.add(identity)
        try:
            children = (item for pair in value.items() for item in pair) if isinstance(value, dict) else value
            for child in children:
                visit(child, depth + 1)
        finally:
            active.remove(identity)

    visit(data, 0)
    return data


def reusable_workflow(action):
    return bool(re.fullmatch(r'[^/]+/[^/]+/\.github/workflows/[^/]+\.ya?ml', action))


def resolve_local_action(repo, ref):
    """Resolve a ./ local action path against repo root, rejecting traversal."""
    if not ref.startswith('./'):
        raise ValueError('invalid local transitive ref: ' + ref)
    relative = ref[2:]
    if not relative:
        return repo
    if relative.endswith('/'):
        relative = relative[:-1]
        if not relative:
            raise ValueError('invalid local transitive ref: ' + ref)
    parts = []
    for part in relative.split('/'):
        if part == '..' or not LOCAL_SEGMENT.fullmatch(part):
            raise ValueError('invalid local transitive ref: ' + ref)
        if part != '.':
            parts.append(part)
    return repo + ('/' + '/'.join(parts) if parts else '')


def fetch(url, headers=None):
    request = urllib.request.Request(url, headers=headers or {'User-Agent': 'action-pin-verifier'})
    with urllib.request.urlopen(request, timeout=30) as response:
        status = response.status
        return status, response.read()


def verify_online(action, sha, tag):
    repo = '/'.join(action.split('/')[:2])
    ref = 'refs/tags/' + tag
    errors, transitive = [], []
    peeled, status = 'unavailable', 'unavailable'
    try:
        result = subprocess.run(
            ['git', 'ls-remote', '--tags', 'https://github.com/' + repo + '.git', ref, ref + '^{}'],
            check=True, capture_output=True, text=True, timeout=30,
        )
        refs = dict(line.split('\t', 1)[::-1] for line in result.stdout.splitlines())
        peeled = refs.get(ref + '^{}', refs.get(ref, 'missing'))
        if peeled.lower() != sha.lower():
            errors.append('tag missing or peeled SHA mismatch')
    except (OSError, subprocess.SubprocessError, ValueError):
        errors.append('tag lookup failed')
    headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'action-pin-verifier'}
    if os.environ.get('GITHUB_TOKEN'):
        headers['Authorization'] = 'Bearer ' + os.environ['GITHUB_TOKEN']
    verified_commits = set()
    try:
        status, body = fetch('https://api.github.com/repos/' + repo + '/commits/' + sha, headers)
        if status != 200:
            errors.append('commits API returned non-200')
        else:
            commit = json.loads(body)
            if not isinstance(commit, dict) or str(commit.get('sha', '')).lower() != sha.lower():
                errors.append('commit lookup mismatch')
            else:
                verified_commits.add((repo.lower(), sha.lower()))
    except urllib.error.HTTPError as exc:
        status = exc.code
        errors.append('commits API returned non-200')
    except (OSError, ValueError):
        errors.append('commit lookup failed')
    visited = set()

    def inspect(current_action, current_sha, depth):
        parts = current_action.split('/')
        current_repo = '/'.join(parts[:2])
        subpath = '/'.join(parts[2:])
        key = (current_repo.lower(), subpath, current_sha.lower())
        if key in visited:
            return
        if depth > 5:
            errors.append('composite action nesting exceeds 5')
            return
        visited.add(key)
        commit_key = (current_repo.lower(), current_sha.lower())
        if depth and commit_key not in verified_commits:
            try:
                nested_status, _ = fetch(
                    'https://api.github.com/repos/' + current_repo + '/commits/' + current_sha, headers)
                if nested_status != 200:
                    errors.append('nested commits API returned non-200: ' + current_action)
                    return
                verified_commits.add(commit_key)
            except (OSError, ValueError):
                errors.append('nested commit lookup failed: ' + current_action)
                return
        if depth == 0 and reusable_workflow(current_action):
            return
        base = 'https://raw.githubusercontent.com/' + current_repo + '/' + current_sha + '/'
        if subpath:
            base += subpath + '/'
        try:
            try:
                action_status, body = fetch(base + 'action.yml')
            except urllib.error.HTTPError as exc:
                if exc.code != 404:
                    raise
                action_status, body = 404, b''
            if action_status == 404:
                action_status, body = fetch(base + 'action.yaml')
            if action_status != 200:
                raise ValueError('action metadata returned non-200')
            metadata = bounded_yaml(body)
            if not isinstance(metadata, dict) or not isinstance(metadata.get('runs'), dict):
                raise ValueError('invalid action metadata')
            runs = metadata['runs']
            if runs.get('using') == 'composite':
                if not isinstance(runs.get('steps'), list):
                    raise ValueError('invalid composite steps')
                for step in runs['steps']:
                    if not isinstance(step, dict):
                        raise ValueError('invalid composite step')
                    if 'uses' not in step:
                        continue
                    value = step['uses']
                    if not isinstance(value, str):
                        raise ValueError('invalid transitive reference')
                    transitive.append(value)
                    if value.startswith('./'):
                        try:
                            nested_action = resolve_local_action(current_repo, value)
                        except ValueError as exc:
                            errors.append(str(exc))
                            continue
                        inspect(nested_action, current_sha, depth + 1)
                        continue
                    if not PIN.fullmatch(value):
                        errors.append('mutable transitive ref: ' + value)
                        continue
                    nested_action, nested_sha = value.rsplit('@', 1)
                    inspect(nested_action, nested_sha, depth + 1)
        except (OSError, ValueError, yaml.YAMLError, RecursionError):
            errors.append('action metadata lookup or parsing failed: ' + current_action)

    inspect(action, sha, 0)
    return errors, peeled, status, transitive


def check(workflow_dir, online=False, allow_unverified=False):
    files = sorted(Path(workflow_dir).glob('*.yml')) + sorted(Path(workflow_dir).glob('*.yaml'))
    if not files:
        print('ERROR: no workflow files found', file=sys.stderr)
        return False
    pins, ok = {}, True
    for path in files:
        source = path.read_text(encoding='utf-8')
        try:
            data = bounded_yaml(source)
            root = yaml.compose(source, Loader=yaml.SafeLoader)
            if not isinstance(data, dict) or not isinstance(data.get('jobs'), dict):
                raise ValueError('missing jobs mapping')
            jobs = next(value for key, value in root.value if key.value == 'jobs')
            if not isinstance(jobs, yaml.MappingNode):
                raise ValueError('invalid jobs mapping')
            lines = source.splitlines()
            for node in uses_nodes(jobs):
                number = node.start_mark.line + 1
                value = node.value if isinstance(node, yaml.ScalarNode) else ''
                match = PIN.fullmatch(value)
                # The tag is a trailing comment on the scalar's first line.
                comment = TAG.search(lines[node.start_mark.line][node.start_mark.column:])
                if not match or not comment:
                    print(f'FAIL {path}:{number}: invalid uses pin or missing tag comment: {value}')
                    ok = False
                    continue
                action, sha = value.rsplit('@', 1)
                pins.setdefault((action, sha.lower(), comment.group(1)), []).append(f'{path}:{number}')
        except (yaml.YAMLError, ValueError, StopIteration, AttributeError, RecursionError) as exc:
            print(f'FAIL {path}: invalid workflow YAML: {exc}')
            ok = False
    if not pins:
        print('ERROR: no action pins found', file=sys.stderr)
        return False
    for (action, sha, tag), locations in pins.items():
        if online:
            errors, peeled, status, transitive = verify_online(action, sha, tag)
            print(f'{"FAIL" if errors else "OK"} {action}@{sha} # {tag} | peeled={peeled} | '
                  f'commits_api={status} | transitive={", ".join(transitive) or "none"} '
                  f'({", ".join(locations)})' + (': ' + '; '.join(errors) if errors else ''))
            ok = ok and not errors
        else:
            print(f'UNVERIFIED {action}@{sha} # {tag} ({", ".join(locations)})')
    return ok and (online or allow_unverified)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--online', action='store_true')
    mode.add_argument('--offline', action='store_true')
    parser.add_argument('--allow-unverified', action='store_true')
    args = parser.parse_args()
    try:
        return 0 if check(ROOT / '.github/workflows', args.online, args.allow_unverified) else 2
    except (OSError, UnicodeError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
