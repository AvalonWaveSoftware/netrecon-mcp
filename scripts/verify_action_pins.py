#!/usr/bin/env python3
"""Check workflow action references and, optionally, their upstream release tags."""
import argparse
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINE = re.compile(r'\buses\s*:')
PIN = re.compile(
    r'^\s*(?:-\s*)?uses\s*:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)'
    r'@([0-9a-fA-F]{40})\s+#\s*(v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.\-]+)?)\s*$'
)


def verify_online(action, sha, tag):
    """Resolve both tag and commit; any unavailable or inconsistent evidence fails."""
    repo = '/'.join(action.split('/')[:2])
    ref = 'refs/tags/' + tag
    errors = []
    try:
        result = subprocess.run(
            ['git', 'ls-remote', '--tags', 'https://github.com/' + repo + '.git', ref, ref + '^{}'],
            check=True, capture_output=True, text=True, timeout=30,
        )
        refs = dict(line.split('\t', 1)[::-1] for line in result.stdout.splitlines())
        resolved = refs.get(ref + '^{}', refs.get(ref, ''))
        if resolved.lower() != sha.lower():
            errors.append('tag missing or SHA mismatch')
    except (OSError, subprocess.SubprocessError, ValueError):
        errors.append('tag lookup failed')
    try:
        request = urllib.request.Request(
            'https://api.github.com/repos/' + repo + '/commits/' + sha,
            headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'action-pin-verifier'},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            commit = json.load(response)
        if not isinstance(commit, dict) or commit.get('sha', '').lower() != sha.lower():
            errors.append('commit lookup mismatch')
    except (OSError, ValueError, TypeError, AttributeError, urllib.error.URLError):
        errors.append('commit lookup failed')
    return errors


def check(workflow_dir, online=False):
    files = sorted(Path(workflow_dir).glob('*.yml')) + sorted(Path(workflow_dir).glob('*.yaml'))
    if not files:
        print('ERROR: no workflow files found', file=sys.stderr)
        return False
    pins = {}
    ok = True
    for path in files:
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
            if line.lstrip().startswith('#') or not LINE.search(line):
                continue
            match = PIN.fullmatch(line)
            if not match:
                print(f'FAIL {path}:{number}: invalid uses pin: {line.strip()}')
                ok = False
                continue
            action, sha, tag = match.groups()
            pins.setdefault((action, sha.lower(), tag), []).append(f'{path}:{number}')
    if not pins:
        print('ERROR: no action pins found', file=sys.stderr)
        return False
    for (action, sha, tag), locations in pins.items():
        errors = verify_online(action, sha, tag) if online else []
        print(f'{"FAIL" if errors else "OK"} {action}@{sha} # {tag} ({", ".join(locations)})'
              + (': ' + '; '.join(errors) if errors else ''))
        ok = ok and not errors
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--online', action='store_true')
    mode.add_argument('--offline', action='store_true')
    args = parser.parse_args()
    try:
        return 0 if check(ROOT / '.github/workflows', args.online) else 1
    except (OSError, UnicodeError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
