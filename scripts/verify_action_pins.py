#!/usr/bin/env python3
"""Verify workflow action pins against upstream tags, commits, reusable workflows, and composites."""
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
REUSABLE_WORKFLOW = re.compile(
    r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$'
)
LOCAL_REUSABLE_WORKFLOW = re.compile(r'^\./\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$')

MAX_YAML_DEPTH = 32
MAX_YAML_NODES = 10000
MAX_NESTING_DEPTH = 5
MAX_REMOTE_REQUESTS = 100
MAX_REMOTE_BYTES = 2 * 1024 * 1024


class RequestBudgetExceeded(ValueError):
    """Raised when remote HTTP fetches exceed MAX_REMOTE_REQUESTS."""


class UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""


def _construct_unique_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in mapping
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(None, None, 'unhashable mapping key', key_node.start_mark) from exc
        if duplicate:
            raise yaml.constructor.ConstructorError(None, None, 'duplicate mapping key', key_node.start_mark)
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)

def _has_dot_segment(path_str):
    return any(part in ('.', '..') for part in path_str.split('/'))


def _check_yaml_node_budget(root, max_nodes=None, max_depth=None):
    """Walk a PyYAML Node graph enforcing depth, cycle, and node-count bounds."""
    node_limit = MAX_YAML_NODES if max_nodes is None else max_nodes
    depth_limit = MAX_YAML_DEPTH if max_depth is None else max_depth
    visited_count = 0
    active = set()

    def walk(current, depth):
        nonlocal visited_count
        if depth > depth_limit:
            raise ValueError(f'YAML nesting exceeds {depth_limit}')
        visited_count += 1
        if visited_count > node_limit:
            raise ValueError(f'YAML node traversal budget exceeded ({node_limit})')
        if isinstance(current, yaml.MappingNode):
            identity = id(current)
            if identity in active:
                raise ValueError('cyclic YAML alias')
            active.add(identity)
            try:
                for key, value in current.value:
                    walk(key, depth + 1)
                    walk(value, depth + 1)
            finally:
                active.remove(identity)
        elif isinstance(current, yaml.SequenceNode):
            identity = id(current)
            if identity in active:
                raise ValueError('cyclic YAML alias')
            active.add(identity)
            try:
                for value in current.value:
                    walk(value, depth + 1)
            finally:
                active.remove(identity)

    if root is not None:
        walk(root, 0)


def uses_nodes(node, max_nodes=None, max_depth=None):
    """Yield structurally identified uses values within node, depth, and cycle bounds."""
    node_limit = MAX_YAML_NODES if max_nodes is None else max_nodes
    depth_limit = MAX_YAML_DEPTH if max_depth is None else max_depth
    visited_count = 0
    active = set()

    def walk(current, depth):
        nonlocal visited_count
        if depth > depth_limit:
            raise ValueError(f'YAML nesting exceeds {depth_limit}')
        visited_count += 1
        if visited_count > node_limit:
            raise ValueError(f'YAML node traversal budget exceeded ({node_limit})')
        if isinstance(current, yaml.MappingNode):
            identity = id(current)
            if identity in active:
                raise ValueError('cyclic YAML alias')
            active.add(identity)
            try:
                for key, value in current.value:
                    if isinstance(key, yaml.ScalarNode):
                        visited_count += 1
                        if visited_count > node_limit:
                            raise ValueError(
                                f'YAML node traversal budget exceeded ({node_limit})'
                            )
                        if key.value == 'uses':
                            visited_count += 1
                            if visited_count > node_limit:
                                raise ValueError(
                                    f'YAML node traversal budget exceeded ({node_limit})'
                                )
                            yield value
                            continue
                    else:
                        yield from walk(key, depth + 1)
                    yield from walk(value, depth + 1)
            finally:
                active.remove(identity)
        elif isinstance(current, yaml.SequenceNode):
            identity = id(current)
            if identity in active:
                raise ValueError('cyclic YAML alias')
            active.add(identity)
            try:
                for value in current.value:
                    yield from walk(value, depth + 1)
            finally:
                active.remove(identity)

    if node is not None:
        yield from walk(node, 0)


def parse_bounded_yaml(source, max_nodes=None, max_depth=None):
    """Compose and load YAML while enforcing node-count, depth, and cycle bounds."""
    node_limit = MAX_YAML_NODES if max_nodes is None else max_nodes
    depth_limit = MAX_YAML_DEPTH if max_depth is None else max_depth
    root = yaml.compose(source, Loader=yaml.SafeLoader)
    _check_yaml_node_budget(root, max_nodes=node_limit, max_depth=depth_limit)
    data = yaml.load(source, Loader=UniqueKeyLoader)
    active = set()
    visited_count = 0

    def visit(value, depth):
        nonlocal visited_count
        if depth > depth_limit:
            raise ValueError(f'YAML nesting exceeds {depth_limit}')
        visited_count += 1
        if visited_count > node_limit:
            raise ValueError(f'YAML node traversal budget exceeded ({node_limit})')
        if not isinstance(value, (dict, list)):
            return
        identity = id(value)
        if identity in active:
            raise ValueError('cyclic YAML alias')
        active.add(identity)
        try:
            if isinstance(value, dict):
                for key, child in value.items():
                    visit(key, depth + 1)
                    visit(child, depth + 1)
            else:
                for child in value:
                    visit(child, depth + 1)
        finally:
            active.remove(identity)

    visit(data, 0)
    return data, root


def bounded_yaml(source, max_nodes=None, max_depth=None):
    """Load YAML and reject recursive aliases, excessive depth, and node budget blowups."""
    data, _ = parse_bounded_yaml(source, max_nodes=max_nodes, max_depth=max_depth)
    return data


def _workflow_uses_nodes(source, max_nodes=None, max_depth=None):
    """Parse workflow YAML within bounds and return all structurally identified uses nodes."""
    node_limit = MAX_YAML_NODES if max_nodes is None else max_nodes
    depth_limit = MAX_YAML_DEPTH if max_depth is None else max_depth
    data, root = parse_bounded_yaml(source, max_nodes=node_limit, max_depth=depth_limit)
    if not isinstance(data, dict) or not isinstance(data.get('jobs'), dict):
        raise ValueError('missing jobs mapping')
    if not isinstance(root, yaml.MappingNode):
        raise ValueError('invalid workflow root mapping')
    jobs = next(
        value
        for key, value in root.value
        if isinstance(key, yaml.ScalarNode) and key.value == 'jobs'
    )
    if not isinstance(jobs, yaml.MappingNode):
        raise ValueError('invalid jobs mapping')
    return list(uses_nodes(jobs, max_nodes=node_limit, max_depth=depth_limit))


def reusable_workflow(action):
    return bool(REUSABLE_WORKFLOW.fullmatch(action)) and not _has_dot_segment(action)


def local_reusable_workflow(ref):
    return bool(LOCAL_REUSABLE_WORKFLOW.fullmatch(ref)) and not _has_dot_segment(ref[2:])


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


def infer_repo_root(workflow_dir):
    """Infer repository root from a workflow directory path."""
    wf_path = Path(workflow_dir).resolve()
    if wf_path.name == 'workflows' and wf_path.parent.name == '.github':
        return wf_path.parent.parent
    return wf_path


def _resolve_within_repo(repo_root, relative_parts):
    """Resolve relative path segments strictly within repo_root without symlink escapes."""
    root_resolved = Path(repo_root).resolve()
    current = root_resolved
    for part in relative_parts:
        if part in ('', '.', '..') or not LOCAL_SEGMENT.fullmatch(part):
            raise ValueError('invalid local path segment: ' + part)
        current = current / part
        if current.is_symlink():
            raise ValueError('symlink local reference not allowed: ' + '/'.join(relative_parts))
    resolved = current.resolve(strict=True)
    if not resolved.is_relative_to(root_resolved):
        raise ValueError('local reference escapes repo root: ' + '/'.join(relative_parts))
    return resolved


def resolve_local_workflow_file(repo_root, ref):
    """Safely resolve a ./.github/workflows/<name>.y(a)ml reference within repo_root."""
    if not local_reusable_workflow(ref):
        raise ValueError('invalid local reusable workflow ref: ' + ref)
    resolved = _resolve_within_repo(repo_root, ref[2:].split('/'))
    if not resolved.is_file():
        raise ValueError('local reusable workflow is not a file: ' + ref)
    return resolved


def resolve_local_action_dir(repo_root, ref):
    """Safely resolve a ./ local action directory within repo_root."""
    if not ref.startswith('./'):
        raise ValueError('invalid local transitive ref: ' + ref)
    relative = ref[2:]
    if relative.endswith('/'):
        relative = relative[:-1]
        if not relative:
            raise ValueError('invalid local transitive ref: ' + ref)
    parts = []
    if relative:
        for part in relative.split('/'):
            if part == '..' or not LOCAL_SEGMENT.fullmatch(part):
                raise ValueError('invalid local transitive ref: ' + ref)
            if part != '.':
                parts.append(part)
    resolved = _resolve_within_repo(repo_root, parts) if parts else Path(repo_root).resolve()
    if not resolved.is_dir():
        raise ValueError('local action directory not found: ' + ref)
    return resolved


def _github_headers():
    headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'action-pin-verifier'}
    if os.environ.get('GITHUB_TOKEN'):
        headers['Authorization'] = 'Bearer ' + os.environ['GITHUB_TOKEN']
    return headers


def fetch(url, headers=None):
    request = urllib.request.Request(url, headers=headers or {'User-Agent': 'action-pin-verifier'})
    with urllib.request.urlopen(request, timeout=30) as response:
        status = response.status
        data = response.read(MAX_REMOTE_BYTES + 1)
    if len(data) > MAX_REMOTE_BYTES:
        raise ValueError(f'remote response exceeds {MAX_REMOTE_BYTES} bytes: {url}')
    return status, data


def _make_bounded_fetch(request_budget, request_limit):
    def bounded_fetch(url, headers=None):
        if request_budget[0] >= request_limit:
            raise RequestBudgetExceeded(f'remote request budget exceeded ({request_limit})')
        request_budget[0] += 1
        return fetch(url, headers)

    return bounded_fetch


def _inspect_remote(
    current_action,
    current_sha,
    depth,
    headers,
    verified_commits,
    visited,
    active_workflows,
    errors,
    transitive,
    bounded_fetch,
    depth_limit,
):
    parts = current_action.split('/')
    current_repo = '/'.join(parts[:2])
    subpath = '/'.join(parts[2:])
    key = (current_repo.lower(), subpath, current_sha.lower())
    is_reusable = reusable_workflow(current_action)
    if key in active_workflows:
        kind = 'reusable workflow' if is_reusable else 'composite action'
        errors.append(kind + ' cycle detected: ' + current_action)
        return
    if depth > depth_limit:
        kind = 'reusable workflow' if is_reusable else 'composite action'
        errors.append(f'{kind} nesting exceeds {depth_limit}')
        return
    if key in visited:
        if depth + visited[key] > depth_limit:
            errors.append(f'nesting exceeds {depth_limit}')
        return visited[key]
    height = 0
    commit_key = (current_repo.lower(), current_sha.lower())
    if depth and commit_key not in verified_commits:
        try:
            nested_status, _ = bounded_fetch(
                'https://api.github.com/repos/' + current_repo + '/commits/' + current_sha,
                headers,
            )
            if nested_status != 200:
                errors.append('nested commits API returned non-200: ' + current_action)
                return
            verified_commits.add(commit_key)
        except RequestBudgetExceeded as exc:
            errors.append(str(exc))
            return
        except (OSError, ValueError):
            errors.append('nested commit lookup failed: ' + current_action)
            return

    active_workflows.add(key)
    if is_reusable:
        url = (
            'https://raw.githubusercontent.com/'
            + current_repo
            + '/'
            + current_sha
            + '/'
            + subpath
        )
        try:
            wf_status, body = bounded_fetch(url)
            if wf_status != 200:
                raise ValueError('reusable workflow returned non-200')
            for node in _workflow_uses_nodes(body):
                if not (
                    isinstance(node, yaml.ScalarNode) and node.tag == 'tag:yaml.org,2002:str'
                ):
                    errors.append(
                        'invalid transitive reference in reusable workflow: ' + current_action
                    )
                    continue
                value = node.value
                transitive.append(value)
                if value.startswith('./'):
                    if local_reusable_workflow(value):
                        nested_action = current_repo + '/' + value[2:]
                        child_height = _inspect_remote(
                            nested_action,
                            current_sha,
                            depth + 1,
                            headers,
                            verified_commits,
                            visited,
                            active_workflows,
                            errors,
                            transitive,
                            bounded_fetch,
                            depth_limit,
                        )
                        height = max(height, 1 + (child_height or 0))
                    else:
                        try:
                            nested_action = resolve_local_action(current_repo, value)
                        except ValueError as exc:
                            errors.append(str(exc))
                            continue
                        child_height = _inspect_remote(
                            nested_action,
                            current_sha,
                            depth + 1,
                            headers,
                            verified_commits,
                            visited,
                            active_workflows,
                            errors,
                            transitive,
                            bounded_fetch,
                            depth_limit,
                        )
                        height = max(height, 1 + (child_height or 0))
                    continue
                if not PIN.fullmatch(value) or _has_dot_segment(value.rsplit('@', 1)[0]):
                    errors.append('mutable transitive ref: ' + value)
                    continue
                nested_action, nested_sha = value.rsplit('@', 1)
                child_height = _inspect_remote(
                    nested_action,
                    nested_sha,
                    depth + 1,
                    headers,
                    verified_commits,
                    visited,
                    active_workflows,
                    errors,
                    transitive,
                    bounded_fetch,
                    depth_limit,
                )
                height = max(height, 1 + (child_height or 0))
        except RequestBudgetExceeded as exc:
            errors.append(str(exc))
        except (
            OSError,
            ValueError,
            StopIteration,
            AttributeError,
            yaml.YAMLError,
            RecursionError,
        ) as exc:
            errors.append(f'reusable workflow lookup or parsing failed: {current_action}: {exc}')
        finally:
            active_workflows.discard(key)
            visited[key] = height
        return height

    # Composite actions also participate in cycle detection.
    base = 'https://raw.githubusercontent.com/' + current_repo + '/' + current_sha + '/'
    if subpath:
        base += subpath + '/'
    try:
        try:
            action_status, body = bounded_fetch(base + 'action.yml')
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            action_status, body = 404, b''
        if action_status == 404:
            action_status, body = bounded_fetch(base + 'action.yaml')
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
                    child_height = _inspect_remote(
                        nested_action,
                        current_sha,
                        depth + 1,
                        headers,
                        verified_commits,
                        visited,
                        active_workflows,
                        errors,
                        transitive,
                        bounded_fetch,
                        depth_limit,
                    )
                    height = max(height, 1 + (child_height or 0))
                    continue
                if not PIN.fullmatch(value) or _has_dot_segment(value.rsplit('@', 1)[0]):
                    errors.append('mutable transitive ref: ' + value)
                    continue
                nested_action, nested_sha = value.rsplit('@', 1)
                child_height = _inspect_remote(
                    nested_action,
                    nested_sha,
                    depth + 1,
                    headers,
                    verified_commits,
                    visited,
                    active_workflows,
                    errors,
                    transitive,
                    bounded_fetch,
                    depth_limit,
                )
                height = max(height, 1 + (child_height or 0))
    except RequestBudgetExceeded as exc:
        errors.append(str(exc))
    except (OSError, ValueError, yaml.YAMLError, RecursionError) as exc:
        errors.append(f'action metadata lookup or parsing failed: {current_action}: {exc}')
    finally:
        active_workflows.discard(key)
        visited[key] = height
    return height


def verify_online(
    action,
    sha,
    tag,
    max_requests=None,
    max_depth=None,
    request_budget=None,
    verified_commits=None,
):
    repo = '/'.join(action.split('/')[:2])
    ref = 'refs/tags/' + tag
    errors, transitive = [], []
    peeled, status = 'unavailable', 'unavailable'
    request_limit = MAX_REMOTE_REQUESTS if max_requests is None else max_requests
    depth_limit = MAX_NESTING_DEPTH if max_depth is None else max_depth
    budget = [0] if request_budget is None else request_budget
    bounded_fetch = _make_bounded_fetch(budget, request_limit)
    try:
        if budget[0] >= request_limit:
            raise RequestBudgetExceeded(f'remote request budget exceeded ({request_limit})')
        budget[0] += 1
        result = subprocess.run(
            ['git', 'ls-remote', '--tags', 'https://github.com/' + repo + '.git', ref, ref + '^{}'],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        refs = dict(line.split('\t', 1)[::-1] for line in result.stdout.splitlines())
        peeled = refs.get(ref + '^{}', refs.get(ref, 'missing'))
        if peeled.lower() != sha.lower():
            errors.append('tag missing or peeled SHA mismatch')
    except RequestBudgetExceeded as exc:
        errors.append(str(exc))
        return errors, peeled, status, transitive
    except (OSError, subprocess.SubprocessError, ValueError):
        errors.append('tag lookup failed')
    headers = _github_headers()
    commits = set() if verified_commits is None else verified_commits
    try:
        status, body = bounded_fetch(
            'https://api.github.com/repos/' + repo + '/commits/' + sha, headers
        )
        if status != 200:
            errors.append('commits API returned non-200')
        else:
            commit = json.loads(body)
            if not isinstance(commit, dict) or str(commit.get('sha', '')).lower() != sha.lower():
                errors.append('commit lookup mismatch')
            else:
                commits.add((repo.lower(), sha.lower()))
    except RequestBudgetExceeded as exc:
        errors.append(str(exc))
        return errors, peeled, status, transitive
    except urllib.error.HTTPError as exc:
        status = exc.code
        errors.append('commits API returned non-200')
    except (OSError, ValueError):
        errors.append('commit lookup failed')

    visited = {}
    active_workflows = set()
    _inspect_remote(
        action,
        sha,
        0,
        headers,
        commits,
        visited,
        active_workflows,
        errors,
        transitive,
        bounded_fetch,
        depth_limit,
    )
    return errors, peeled, status, transitive


def verify_local_reusable_workflow(
    ref,
    repo_root,
    caller_rel=None,
    online=False,
    max_requests=None,
    max_depth=None,
    request_budget=None,
    verified_commits=None,
):
    """Recursively inspect a local ./.github/workflows/... reusable workflow within repo_root."""
    errors, transitive = [], []
    request_limit = MAX_REMOTE_REQUESTS if max_requests is None else max_requests
    depth_limit = MAX_NESTING_DEPTH if max_depth is None else max_depth
    budget = [0] if request_budget is None else request_budget
    bounded_fetch = _make_bounded_fetch(budget, request_limit)
    headers = _github_headers()
    commits = set() if verified_commits is None else verified_commits
    remote_visited = {}
    remote_active = set()
    local_visited = {}
    local_active = {caller_rel} if caller_rel else set()
    local_action_visited = {}
    local_action_active = set()
    root_resolved = Path(repo_root).resolve()

    def inspect_local_action(local_ref, depth):
        try:
            action_dir = resolve_local_action_dir(root_resolved, local_ref)
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
            return
        rel_dir = action_dir.relative_to(root_resolved).as_posix()
        if depth > depth_limit:
            errors.append(f'composite action nesting exceeds {depth_limit}')
            return
        if rel_dir in local_action_active:
            errors.append('composite action cycle detected: ' + local_ref)
            return 0
        if rel_dir in local_action_visited:
            if depth + local_action_visited[rel_dir] > depth_limit:
                errors.append(f'composite action nesting exceeds {depth_limit}')
            return local_action_visited[rel_dir]
        height = 0
        local_action_active.add(rel_dir)
        meta_path = None
        for candidate_name in ('action.yml', 'action.yaml'):
            candidate = action_dir / candidate_name
            if candidate.is_symlink():
                errors.append('symlink local action metadata not allowed: ' + local_ref)
                local_action_active.discard(rel_dir)
                return
            if candidate.exists():
                resolved_meta = candidate.resolve(strict=True)
                if not resolved_meta.is_relative_to(root_resolved) or not resolved_meta.is_file():
                    errors.append('local action metadata escapes repo root: ' + local_ref)
                    local_action_active.discard(rel_dir)
                    return
                meta_path = resolved_meta
                break
        if meta_path is None:
            errors.append('local action metadata not found: ' + local_ref)
            local_action_active.discard(rel_dir)
            return 0
        try:
            metadata = bounded_yaml(meta_path.read_text(encoding='utf-8'))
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
                        height = max(height, 1 + (inspect_local_action(value, depth + 1) or 0))
                        continue
                    if not PIN.fullmatch(value) or _has_dot_segment(value.rsplit('@', 1)[0]):
                        errors.append('mutable transitive ref: ' + value)
                        continue
                    if online:
                        nested_action, nested_sha = value.rsplit('@', 1)
                        child_height = _inspect_remote(
                            nested_action,
                            nested_sha,
                            depth + 1,
                            headers,
                            commits,
                            remote_visited,
                            remote_active,
                            errors,
                            transitive,
                            bounded_fetch,
                            depth_limit,
                        )
                        height = max(height, 1 + (child_height or 0))
        except RequestBudgetExceeded as exc:
            errors.append(str(exc))
        except (OSError, ValueError, yaml.YAMLError, RecursionError) as exc:
            errors.append(f'local action lookup or parsing failed: {local_ref}: {exc}')
        finally:
            local_action_active.discard(rel_dir)
            local_action_visited[rel_dir] = height
        return height

    def inspect_local_workflow(wf_ref, depth):
        if not local_reusable_workflow(wf_ref):
            errors.append('invalid local reusable workflow ref: ' + wf_ref)
            return
        rel_key = wf_ref[2:]
        if rel_key in local_active:
            errors.append('reusable workflow cycle detected: ' + wf_ref)
            return
        if depth > depth_limit:
            errors.append(f'reusable workflow nesting exceeds {depth_limit}')
            return
        if rel_key in local_visited:
            if depth + local_visited[rel_key] > depth_limit:
                errors.append(f'reusable workflow nesting exceeds {depth_limit}')
            return local_visited[rel_key]
        height = 0
        local_active.add(rel_key)
        try:
            resolved = resolve_local_workflow_file(root_resolved, wf_ref)
            source = resolved.read_text(encoding='utf-8')
            for node in _workflow_uses_nodes(source):
                if not (
                    isinstance(node, yaml.ScalarNode) and node.tag == 'tag:yaml.org,2002:str'
                ):
                    errors.append('invalid transitive reference in reusable workflow: ' + wf_ref)
                    continue
                value = node.value
                transitive.append(value)
                if value.startswith('./'):
                    if local_reusable_workflow(value):
                        height = max(height, 1 + (inspect_local_workflow(value, depth + 1) or 0))
                    else:
                        height = max(height, 1 + (inspect_local_action(value, depth + 1) or 0))
                    continue
                if not PIN.fullmatch(value) or _has_dot_segment(value.rsplit('@', 1)[0]):
                    errors.append('mutable transitive ref: ' + value)
                    continue
                if online:
                    nested_action, nested_sha = value.rsplit('@', 1)
                    child_height = _inspect_remote(
                        nested_action,
                        nested_sha,
                        depth + 1,
                        headers,
                        commits,
                        remote_visited,
                        remote_active,
                        errors,
                        transitive,
                        bounded_fetch,
                        depth_limit,
                    )
                    height = max(height, 1 + (child_height or 0))
        except RequestBudgetExceeded as exc:
            errors.append(str(exc))
        except (
            OSError,
            ValueError,
            StopIteration,
            AttributeError,
            yaml.YAMLError,
            RecursionError,
        ) as exc:
            errors.append(f'local reusable workflow lookup or parsing failed: {wf_ref}: {exc}')
        finally:
            local_active.discard(rel_key)
            local_visited[rel_key] = height
        return height

    inspect_local_workflow(ref, 1)
    return errors, transitive


def check(workflow_dir, online=False, allow_unverified=False, repo_root=None):
    files = sorted(Path(workflow_dir).glob('*.yml')) + sorted(Path(workflow_dir).glob('*.yaml'))
    if not files:
        print('ERROR: no workflow files found', file=sys.stderr)
        return False
    resolved_root = (
        Path(repo_root).resolve() if repo_root is not None else infer_repo_root(workflow_dir)
    )
    pins, local_calls, ok = {}, [], True
    for path in files:
        source = path.read_text(encoding='utf-8')
        try:
            nodes = _workflow_uses_nodes(source)
            lines = source.splitlines()
            resolved_path = path.resolve()
            caller_rel = (
                resolved_path.relative_to(resolved_root).as_posix()
                if resolved_path.is_relative_to(resolved_root)
                else None
            )
            for node in nodes:
                number = node.start_mark.line + 1
                is_str_scalar = (
                    isinstance(node, yaml.ScalarNode) and node.tag == 'tag:yaml.org,2002:str'
                )
                value = node.value if is_str_scalar else ''
                if value.startswith('./'):
                    if local_reusable_workflow(value):
                        local_calls.append((caller_rel, value, f'{path}:{number}'))
                        continue
                    print(
                        f'FAIL {path}:{number}: invalid local reusable workflow ref: {value}'
                    )
                    ok = False
                    continue
                match = PIN.fullmatch(value) and not _has_dot_segment(value.rsplit('@', 1)[0])
                # The tag is a trailing comment on the scalar's first line.
                comment = TAG.search(lines[node.start_mark.line][node.start_mark.column:])
                if not match or not comment:
                    print(f'FAIL {path}:{number}: invalid uses pin or missing tag comment: {value}')
                    ok = False
                    continue
                action, sha = value.rsplit('@', 1)
                pins.setdefault((action, sha.lower(), comment.group(1)), []).append(
                    f'{path}:{number}'
                )
        except (yaml.YAMLError, ValueError, StopIteration, AttributeError, RecursionError) as exc:
            print(f'FAIL {path}: invalid workflow YAML: {exc}')
            ok = False
    if not pins and not local_calls:
        print('ERROR: no action pins found', file=sys.stderr)
        return False
    request_budget = [0]
    verified_commits = set()
    for caller_rel, ref, location in local_calls:
        errors, transitive = verify_local_reusable_workflow(
            ref,
            resolved_root,
            caller_rel=caller_rel,
            online=online,
            request_budget=request_budget,
            verified_commits=verified_commits,
        )
        if errors:
            print(
                f'FAIL {ref} | transitive={", ".join(transitive) or "none"} '
                f'({location}): {"; ".join(errors)}'
            )
            ok = False
        elif online:
            print(f'OK {ref} | transitive={", ".join(transitive) or "none"} ({location})')
        else:
            print(
                f'UNVERIFIED {ref} | transitive={", ".join(transitive) or "none"} ({location})'
            )
    for (action, sha, tag), locations in pins.items():
        if online:
            errors, peeled, status, transitive = verify_online(
                action,
                sha,
                tag,
                request_budget=request_budget,
                verified_commits=verified_commits,
            )
            print(
                f'{"FAIL" if errors else "OK"} {action}@{sha} # {tag} | peeled={peeled} | '
                f'commits_api={status} | transitive={", ".join(transitive) or "none"} '
                f'({", ".join(locations)})' + (': ' + '; '.join(errors) if errors else '')
            )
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
