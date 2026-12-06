#!/usr/bin/env python3
"""Build a proposal; never execute, install, or implicitly approve extension code."""
import collections
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

O = Path('registry-results')
HEX = re.compile(r'[0-9a-f]{64}\Z')
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
COPY = {'exact_copy', 'metadata_or_repack_copy'}


def load(path, default=None):
    path = Path(path)
    if not path.exists() and default is not None:
        return default
    return json.loads(path.read_text(encoding='utf-8'))


def dump(path, data):
    (O / path).write_text(json.dumps(data, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')


def valid_url(url):
    if not isinstance(url, str):
        return False
    try:
        u = urlsplit(url)
        return u.scheme == 'https' and u.hostname in {'raw.githubusercontent.com', 'github.com'} and u.port in {None, 443} and not u.username and not u.password and not u.fragment
    except ValueError:
        return False


def make_entry(row):
    m = row['manifest']
    ident = m.get('id') or m.get('name')
    version = m.get('version')
    if not isinstance(ident, str) or not ID.fullmatch(ident) or ident != row['id']:
        raise ValueError('invalid manifest ID')
    if not isinstance(version, str) or not version.strip() or version != row['version']:
        raise ValueError('invalid manifest version')
    if not HEX.fullmatch(row.get('sha256', '')) or not valid_url(row.get('url')):
        raise ValueError('invalid package checksum or URL')
    if not row.get('code') or not row.get('signature'):
        raise ValueError('no audited executable payload')
    types = m.get('type', [])
    if isinstance(types, str):
        types = [types]
    if not isinstance(types, list) or not all(isinstance(x, str) for x in types):
        raise ValueError('invalid manifest types')
    category = 'download' if 'download_provider' in types else 'integration'
    entry = {'id': ident, 'name': ident, 'display_name': m.get('displayName') or ident,
             'version': version, 'description': m.get('description', ''),
             'download_url': row['url'], 'sha256': row['sha256'], 'category': category,
             'tags': sorted(set(types)), 'downloads': 0}
    if not all(isinstance(entry[k], str) for k in ('display_name', 'description')):
        raise ValueError('invalid display metadata')
    if isinstance(m.get('minAppVersion'), str):
        entry['min_app_version'] = m['minAppVersion']
    return entry


def experimental(original, rows):
    # Conservative static eligibility, not a runtime or security certification.
    def ver(s):
        m = re.fullmatch(r'v?(\d+(?:\.\d+){0,3})', str(s))
        return tuple((list(map(int,m[1].split('.'))) + [0]*4)[:4]) if m else ()
    entries = {e['id']: dict(e) for e in original['extensions']}
    archive, excluded, variants = [], [], []
    signatures = set()
    for r in sorted(rows, key=lambda r: (ver(r.get('version')),r.get('sha256','')), reverse=True):
        try:
            if r.get('status') not in {'standalone_candidate','review_functional_variant','review_older_version_or_fork'}:
                raise ValueError('ambiguous similarity, duplicate or unreadable')
            e = make_entry(r)
            if not ver(e['version']): raise ValueError('ambiguous version')
            if not all(Path(p).suffix.lower() in {'.js','.mjs','.cjs'} for p in r['code']):
                raise ValueError('non-JavaScript payload')
            if not set(e['tags']) & {'metadata_provider','download_provider','lyrics_provider'}:
                raise ValueError('unknown provider type')
            if r['signature'] in signatures: raise ValueError('duplicate signature')
            signatures.add(r['signature'])
            old = entries.get(e['id'])
            if old:
                if old.get('sha256') == e['sha256']: continue
                variants.append({'entry':e,'status':r['status'],'comparisons':r.get('comparisons',[])})
                # Never silently replace a stable provider with an unrelated fork.
                archive.append(e); continue
            entries[e['id']] = e
        except (ValueError,KeyError,TypeError) as exc:
            excluded.append({'id':r.get('id'),'sha256':r.get('sha256'),'reason':str(exc)})
    result = dict(original, extensions=sorted(entries.values(),key=lambda e:e['id']))
    dump('registry-experimental.json',result)
    dump('experimental-variants.json',variants)
    dump('experimental-archive.json',archive)
    dump('experimental-excluded.json',excluded)
    dump('experimental-summary.json',{'total':len(entries),'new':len(entries)-len(original['extensions']),'runtime_tested':False,'security_certified':False,'variants':len(variants),'excluded':len(excluded)})


def main():
    O.mkdir(exist_ok=True)
    original = load('registry.json')
    rows = load('functional-results/audit.json')
    audit_summary = load('functional-results/summary.json')
    approvals = load('registry_approvals.json', {'approvals': []})['approvals']
    history = load('registry-history.json', {'entries': []})
    if not isinstance(rows, list) or audit_summary.get('total') != len(rows) or not rows:
        raise ValueError('empty or inconsistent functional audit')
    if not isinstance(original.get('extensions'), list):
        raise ValueError('invalid current registry')
    entries = {x['id']: x for x in original['extensions']}
    if len(entries) != len(original['extensions']):
        raise ValueError('existing registry has duplicate IDs')
    experimental(original, rows)
    approved = {}
    for a in approvals:
        sha = a['sha256']; ident = a['id']
        if not HEX.fullmatch(sha) or not ID.fullmatch(ident) or sha in approved:
            raise ValueError('invalid or duplicate approval')
        if a.get('tested') is not True or a.get('distribution_reviewed') is not True:
            raise ValueError('approval requires tested and distribution_reviewed=true')
        approved[sha] = a
    existing_shas = {x.get('sha256') for x in entries.values()}
    seen = set(); applied = []; rejected = []; pending = []; copies = []; unreadable = []
    # Only a single approval can change any one ID in a run.
    targets = collections.Counter(a['id'] for a in approved.values())
    for r in sorted(rows, key=lambda x: (x.get('status') in COPY, x.get('key', ''))):
        sha = r.get('sha256'); status = r.get('status', '')
        if status in COPY:
            copies.append(r); continue
        if status == 'unreadable' or not sha:
            unreadable.append(r); continue
        if sha in seen:
            continue
        seen.add(sha)
        if sha in existing_shas:
            continue
        a = approved.get(sha)
        if not a:
            pending.append(r); continue
        try:
            if status != 'standalone_candidate' and not status.startswith('review_'):
                raise ValueError('not a reviewed candidate')
            entry = make_entry(r)
            ident = entry['id']
            if ident != a['id'] or targets[ident] != 1:
                raise ValueError('approval ID mismatch or multiple approved versions')
            if a.get('url') != entry['download_url']:
                raise ValueError('approved URL mismatch')
            old = entries.get(ident)
            if old is not None:
                if a.get('replaces_sha256') != old.get('sha256'):
                    raise ValueError('ID collision: explicit replaces_sha256 required')
                history['entries'].append({'superseded_by': sha, 'entry': old})
            elif a.get('replaces_sha256'):
                raise ValueError('replacement target does not exist')
            entries[ident] = entry
            applied.append({'id': ident, 'sha256': sha, 'replaced': old.get('sha256') if old else None})
        except (KeyError, TypeError, ValueError) as e:
            rejected.append({'sha256': sha, 'reason': str(e)})
            pending.append(r)
    unmatched = sorted(set(approved) - seen - existing_shas)
    # Preserve all existing entries and top-level registry metadata. Do not remove anything on a partial scan.
    result = dict(original)
    if applied:
        result['extensions'] = sorted(entries.values(), key=lambda x: x['id'])
    dump('registry.json', result)
    dump('registry-history.json', history)
    dump('candidates.json', pending)
    dump('duplicates.json', copies)
    dump('unreadable.json', unreadable)
    summary = {'existing': len(original['extensions']), 'proposed': len(entries), 'applied': applied,
               'pending': len(pending), 'duplicates': len(copies), 'unreadable': len(unreadable),
               'rejected_approvals': rejected, 'unmatched_approvals': unmatched,
               'verified_functional_count': None, 'audit_counts': audit_summary.get('counts', {})}
    dump('summary.json', summary)
    print(json.dumps(summary, indent=2))
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as f:
            f.write('changed=' + ('true' if applied else 'false') + '\n')
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as f:
            f.write(f"## Registry proposal\nExisting: {summary['existing']} | Proposed: {summary['proposed']} | Pending: {summary['pending']} | Duplicates: {summary['duplicates']} | Unreadable: {summary['unreadable']}\n")


if __name__ == '__main__':
    main()
