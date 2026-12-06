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
    """Static catalog, not a runtime test. No execution of downloaded code."""
    def ver(s):
        m = re.fullmatch(r'v?(\d+(?:\.\d+){0,3})', str(s))
        return tuple((list(map(int, m[1].split('.'))) + [0]*4)[:4]) if m else ()

    def origin(url):
        u = urlsplit(url or '')
        return '/'.join(u.path.strip('/').split('/')[:2]).lower()

    def urls(r):
        return [u for u in [r.get('url'), *r.get('urls', [])] if valid_url(u)]

    def pinned(u):
        p = urlsplit(u).path.strip('/').split('/')
        return urlsplit(u).hostname == 'raw.githubusercontent.com' and len(p) > 3 and bool(re.fullmatch(r'[0-9a-f]{40}', p[2]))

    def compatibility(r):
        m = r['manifest']; ident = r['id'].lower()
        sources = {origin(u) for u in urls(r)}
        names = ' '.join(sources)
        desc = str(m.get('description', '')).lower()
        if any(t in names for t in ('libremusic', 'zen-extensions', 'lokal-player', '/yazhal')) or ident.startswith('zen-'):
            return 'other application'
        if ident in {'local-test', 'apple-itunes-demo', 'my-music-extension', 'yt_music'} or re.search(r'\b(demo|sample extension|test extension)\b', desc):
            return 'demo or obsolete prototype'
        if ident in {'navidrome', 'monochrome-tidal', 'qobuz-official', 'soundcloudlite'}:
            return 'special runtime or target app not established'
        if any('non-working' in u.lower() for u in urls(r)):
            return 'non-working release'
        if not ('mornye' in names or 'spotiflac' in names or 'mornye' in desc or 'spotiflac' in desc or any(u.lower().endswith(('.mornye-ext', '.spotiflac-ext')) for u in urls(r)) or 'ldw0403-netizen/k-music' in sources):
            return 'target app not established'
        return None

    entries = {e['id']: dict(e) for e in original['extensions']}
    original_count = len(entries)
    excluded, archive, alternatives, updates, new = [], [], [], [], []
    groups = collections.defaultdict(list)
    seen = set()
    allowed = {'standalone_candidate', 'review_functional_variant', 'review_older_version_or_fork', 'review_same_code_changed_manifest_or_assets', 'review_cross_id_similarity', 'exact_copy', 'metadata_or_repack_copy'}
    for r in rows:
        try:
            if r.get('status') not in allowed or r.get('errors'):
                raise ValueError('unreadable or failed audit')
            e = make_entry(r)
            if not ver(e['version']): raise ValueError('non-stable or ambiguous version')
            if not all(Path(p).suffix.lower() in {'.js','.mjs','.cjs'} for p in r['code']):
                raise ValueError('non-JavaScript payload')
            if not set(e['tags']) & {'metadata_provider','download_provider','lyrics_provider'}:
                raise ValueError('unknown provider type')
            reason = compatibility(r)
            if reason: raise ValueError(reason)
            pu = sorted(u for u in urls(r) if pinned(u))
            if not pu: raise ValueError('no audited commit-pinned package URL')
            if e['sha256'] in seen: raise ValueError('identical package')
            seen.add(e['sha256'])
            e['download_url'] = r['url'] if pinned(r['url']) else pu[0]
            groups[e['id']].append((e,r))
        except (ValueError, KeyError, TypeError) as exc:
            excluded.append({'id':r.get('id'),'sha256':r.get('sha256'),'reason':str(exc)})

    # Preserve stable registry on disk. Known incompatible stable entries are
    # reported but omitted from the experimental catalog, not silently deleted.
    for ident in ('navidrome','monochrome-tidal','qobuz-official','soundcloudlite'):
        if ident in entries:
            excluded.append({'id':ident,'entry':entries.pop(ident),'reason':'special runtime or target app not established'})

    def rank(pair):
        e,r = pair
        return (ver(e['version']), r['status'] not in COPY, e['sha256'])

    for ident, group in sorted(groups.items()):
        group.sort(key=rank, reverse=True)
        old = entries.get(ident)
        if old:
            # Only update automatically from the original publisher, with an
            # audited hash and an attributable URL from the same publisher.
            upstream = origin(old.get('download_url'))
            eligible = [(e,r) for e,r in group if upstream in {origin(u) for u in urls(r)} and ver(e['version']) > ver(old['version'])]
            if eligible:
                e,r = eligible[0]
                own = sorted(u for u in urls(r) if pinned(u) and origin(u)==upstream)
                if own:
                    e = dict(e, download_url=own[0]); entries[ident] = e
                    updates.append({'id':ident,'from':old['version'],'to':e['version'],'entry':e})
                    archive.append({'entry':old,'reason':'superseded upstream'})
        else:
            # Cross-ID similarity needs separate evidence of new functionality.
            eligible = [(e,r) for e,r in group if r['status'] not in COPY | {'review_cross_id_similarity'}]
            if eligible:
                e,r = eligible[0]; entries[ident] = e; new.append(ident)
        selected = entries.get(ident)
        # Keep only newest audited build per publisher/ID in the fork index.
        latest = {}
        for e,r in group:
            key = origin(e['download_url'])
            if key in latest:
                archive.append({'entry':e,'reason':'older or duplicate publisher build'})
                continue
            latest[key] = (e,r)
        for e,r in latest.values():
            if selected and selected['sha256']==e['sha256']: continue
            if selected and origin(selected['download_url'])==origin(e['download_url']) and ver(e['version']) <= ver(selected['version']):
                archive.append({'entry':e,'reason':'not newer than selected upstream'}); continue
            feature_diffs = [{'reference':c.get('reference'),'id':c.get('id'),'version':c.get('version'),'similarity':c.get('similarity'),'added_features':[x for x in c.get('added_features',[]) if not x.startswith('permissions:')],'removed_features':[x for x in c.get('removed_features',[]) if not x.startswith('permissions:')]} for c in r.get('comparisons',[]) if c.get('id') == ident or r['status']=='review_cross_id_similarity']
            alternatives.append({'entry':e,'source':origin(e['download_url']),'status':r['status'],'feature_differences':feature_diffs,'functional_uniqueness_confirmed':False})

    # Collapse same-ID copies and near-identical revisions across publishers.
    # Comparison edges are evidence of similarity, not proof of shared authorship.
    row_by_sha = {r.get('sha256'): r for r in rows if r.get('sha256')}
    row_by_key = {r.get('key'): r for r in rows if r.get('key')}
    def substantive(r):
        return frozenset(x for x in r.get('features', []) if not x.startswith('permissions:'))
    selected_rows = {ident:row_by_sha.get(e.get('sha256'), {}) for ident,e in entries.items()}
    compact = []
    for ident, items in __import__('itertools').groupby(sorted(alternatives, key=lambda a:a['entry']['id']), key=lambda a:a['entry']['id']):
        pool = sorted(items, key=lambda a:ver(a['entry']['version']), reverse=True)
        kept = []
        for a in pool:
            r = row_by_sha[a['entry']['sha256']]
            current = selected_rows.get(ident, {})
            refs = [row_by_sha[b['entry']['sha256']] for b in kept]
            if current: refs.append(current)
            same = next((b for b in refs if (r.get('code') == b.get('code') and substantive(r)==substantive(b)) or (r.get('signature') == b.get('signature'))), None)
            if same:
                archive.append({'entry':a['entry'],'reason':'same executable payload and declared features','reference_sha256':same['sha256']}); continue
            # Only collapse near-identical older builds if the compared build
            # is at least as new and no declared functional difference exists.
            match = None
            for c in r.get('comparisons', []):
                b = row_by_key.get(c.get('reference'), {})
                if b and b.get('id')==ident and b.get('sha256') in {x.get('sha256') for x in refs} and ver(b.get('version')) >= ver(r.get('version')) and (c.get('similarity') or 0)>=0.97 and substantive(r)==substantive(b):
                    match=b; break
            if match:
                archive.append({'entry':a['entry'],'reason':'near-identical revision, same declared features','reference_sha256':match['sha256']}); continue
            a['declared_feature_difference'] = bool(current and substantive(current)!=substantive(r))
            kept.append(a)
        compact.extend(kept)
    alternatives = compact

    # Identical code+feature signatures across selected IDs are not counted twice.
    by_sha = {r.get('sha256'):r for r in rows if r.get('signature')}
    used = {}
    for ident in sorted(entries, key=lambda i: (i in new, i)):
        e = entries[ident]; sig = by_sha.get(e.get('sha256'),{}).get('signature')
        if sig and sig in used and ident in new:
            excluded.append({'entry':entries.pop(ident),'reason':'same audited signature as '+used[sig]}); new.remove(ident)
        elif sig: used[sig] = ident
    result = dict(original, extensions=sorted(entries.values(),key=lambda e:e['id']))
    dump('registry-experimental.json',result)
    dump('experimental-variants.json',alternatives)
    dump('experimental-archive.json',archive)
    dump('experimental-excluded.json',excluded)
    dump('experimental-updates.json',updates)
    summary = {'total':len(entries),'stable_total':original_count,'new':len(new),'new_ids':new,'upstream_updates':len(updates),'variants':len(alternatives),'archived':len(archive),'excluded':len(excluded),'runtime_tested':False,'security_certified':False,'verified_functional_count':None,'freshness_scope':'available audit only'}
    dump('experimental-summary.json',summary)
    print('Experimental v1.2:', json.dumps(summary, ensure_ascii=False))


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
