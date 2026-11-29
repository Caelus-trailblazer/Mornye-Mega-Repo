#!/usr/bin/env python3
"""Read-only Mornye registry audit; never runs or installs extensions."""
import argparse, concurrent.futures, hashlib, json, os, random, re, time
from collections import defaultdict, Counter
from pathlib import Path
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

API = 'https://api.github.com'
ROOT = 'mornyeapp/Mornye-Extension'
SEEDS = '''mornyeapp/Mornye-Extension zarzet/SpotiFLAC-Extension spotiflacapp/SpotiFLAC-Extension a53hype/lyric-extension AlexRabbit/SpoitiLists ashameonme62-dev/SpotiFLAC-Extension Amonoman/SpotiFLAC-Extension-yt-music KrishiPatel279/Mornye-Extensiontest qkiee/spotiflac-extension keviiixaviiii/lyric-extension FedMedTim/MornyeFMT-extensions naufalardh/LiteP-Extension Akramx15/mornye-extensions ConZ99/Mornye-Extension OreoMuncher45/spotiflac-extensions AnecaW/Mornye-Extension LuckyK-Bit/SpotiFLAC-Extension parsawhh/mornye-quranrecite-extension BzrichX/My-SpotiFLAC-Extensions gemtuc01-design/youtube-music-provider HemanthJabalpuri/spotiflac-jiosaavn-extension'''.split()
FILES = ('registry.json','registry-unified.json','registry-python.json','manifest.json')
TOKEN = os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN') or ''

def request(url, api=False):
    headers = {'User-Agent':'mornye-registry-audit/1.0','Accept':'application/vnd.github+json' if api else '*/*'}
    if api and TOKEN: headers['Authorization'] = 'Bearer '+TOKEN
    for attempt in range(4):
        try:
            with urlopen(Request(url, headers=headers), timeout=25) as r:
                data = r.read(8*1024*1024+1)
                if len(data)>8*1024*1024: return 'too_large',None,{}
                return 'ok',data,dict(r.headers.items())
        except HTTPError as e:
            if e.code==404: return 'not_found',None,{}
            if e.code not in (403,429,500,502,503,504): return f'http_{e.code}',None,{}
            delay = min(60, float(e.headers.get('Retry-After') or 2**attempt)) if (e.headers.get('Retry-After') or '').isdigit() else 2**attempt
            status=f'http_{e.code}'
        except (URLError,TimeoutError,OSError):
            delay=2**attempt; status='network_error'
        if attempt<3: time.sleep(delay+random.random())
    return status,None,{}

def api_json(path):
    s,b,h=request(API+path,True)
    if s!='ok': raise RuntimeError(f'{s}: {path}')
    return json.loads(b),h

def pages(path, key=None):
    page=1
    while True:
        sep='&' if '?' in path else '?'
        obj,h=api_json(f'{path}{sep}per_page=100&page={page}')
        if key and obj.get('incomplete_results'): raise RuntimeError('GitHub returned incomplete search results')
        batch=obj[key] if key else obj
        yield from batch
        if len(batch)<100 or 'rel="next"' not in h.get('Link',h.get('link','')): break
        if key and page>=10: raise RuntimeError('GitHub search cap of 1000 reached')
        page+=1

def discover(search):
    repos={}; errors=[]; counts={}; root=None
    def add(r, source):
        if r.get('private'): return
        rid=str(r['id']); old=repos.get(rid)
        if old: old['sources']=sorted(set(old['sources']+[source])); return
        repos[rid]={'id':rid,'name':r['full_name'],'branch':r.get('default_branch') or 'main','fork':r.get('fork'),'sources':[source]}
    try:
        root,_=api_json('/repos/'+ROOT);add(root,'official')
        counts['reported_forks']=root.get('forks_count')
        for r in pages('/repos/'+root['full_name']+'/forks?sort=oldest'): add(r,'official_fork_list')
        counts['listed_official_forks']=sum('official_fork_list' in r['sources'] for r in repos.values())
    except Exception as e: errors.append({'source':'official_forks','error':str(e)})
    for name in SEEDS:
        if any(r['name'].lower()==name.lower() for r in repos.values()): continue
        try: r,_=api_json('/repos/'+name);add(r,'known_seed')
        except Exception as e: errors.append({'source':name,'error':str(e)})
    if search:
        for q in ['Mornye-Extension fork:true','SpotiFLAC-Extension fork:true','Mornye extension in:name,description fork:true','SpotiFLAC extension in:name,description fork:true']:
            try:
                for r in pages('/search/repositories?'+urlencode({'q':q}), 'items'): add(r,'search:'+q)
            except Exception as e: errors.append({'source':q,'error':str(e)})
            time.sleep(2)
    return sorted(repos.values(),key=lambda r:r['name'].lower()),errors,counts

def scan_repo(repo):
    base='https://raw.githubusercontent.com/'+repo['name']+'/'+quote(repo['branch'],safe='')+'/'
    result={**repo,'files':[],'entries':[]}
    for path in FILES:
        url=base+path;s,b,_=request(url); item={'path':path,'url':url,'status':s}
        if s=='ok':
            item['sha256']=hashlib.sha256(b).hexdigest()
            try:
                obj=json.loads(b)
                if path=='manifest.json':
                    if not isinstance(obj,dict): raise ValueError('invalid manifest')
                    item['manifest']={k:obj.get(k) for k in ('id','name','displayName','version','type','permissions','minAppVersion')}
                else:
                    entries=obj.get('extensions')
                    if not isinstance(entries,list): raise ValueError('extensions must be a list')
                    item['entries']=len(entries)
                    for e in entries:
                        if not isinstance(e,dict) or not isinstance(e.get('id'),str) or not e['id'].strip():
                            item['invalid_entries']=item.get('invalid_entries',0)+1;continue
                        result['entries'].append({'source':url,'entry':e,'runtime':e.get('runtime') or ('python' if path=='registry-python.json' else 'unspecified')})
            except (ValueError,TypeError,AttributeError) as e: item['status']='invalid_json_or_schema';item['error']=str(e)
        result['files'].append(item)
    return result

def summarize(results):
    groups=defaultdict(list); versions=defaultdict(set); hashes=defaultdict(set); registries=defaultdict(list)
    for r in results:
        for f in r['files']:
            if f['path']!='manifest.json' and f['status']=='ok': registries[f['sha256']].append(f['url'])
        for x in r['entries']:
            e=x['entry'];id=e['id'];groups[id].append(x)
            versions[id].add(str(e.get('version','')))
            if e.get('sha256'): hashes[id].add(str(e['sha256']).lower())
    return {'repos_attempted':len(results),'repos_with_valid_registry':sum(any(f['path']!='manifest.json' and f['status']=='ok' for f in r['files']) for r in results),'repos_without_valid_registry':sum(not any(f['path']!='manifest.json' and f['status']=='ok' for f in r['files']) for r in results),'file_statuses':dict(Counter(f['status'] for r in results for f in r['files'])),'unique_registry_contents':len(registries),'valid_registry_files':sum(map(len,registries.values())),'unique_extension_ids':len(groups),'ids':{id:{'versions':sorted(versions[id]),'declared_sha256':sorted(hashes[id]),'occurrences':len(x),'sources':sorted(set(e['source'] for e in x))} for id,x in sorted(groups.items())},'identical_registries':[v for v in registries.values() if len(v)>1]},groups

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='results');p.add_argument('--workers',type=int,default=6);p.add_argument('--no-search',action='store_true');p.add_argument('--limit',type=int,default=0,help='optional smoke test limit');a=p.parse_args()
    out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    repos,errors,counts=discover(not a.no_search)
    (out/'discovery.json').write_text(json.dumps({'counts':counts,'repos':repos,'errors':errors},indent=2,ensure_ascii=False))
    if not repos: raise SystemExit('Discovery returned no repositories; see discovery.json')
    todo=repos[:a.limit] if a.limit else repos
    results=[]
    with (out/'repos.jsonl').open('w') as log, concurrent.futures.ThreadPoolExecutor(max_workers=max(1,min(a.workers,12))) as pool:
        for i,r in enumerate(pool.map(scan_repo,todo),1):
            results.append(r);log.write(json.dumps(r,ensure_ascii=False)+'\n');log.flush()
            if i%25==0 or i==len(todo): print(f'{i}/{len(todo)} repositories attempted',flush=True)
    summary,groups=summarize(results)
    summary.update({'discovery':counts,'discovery_errors':errors,'repos_discovered':len(repos),'repos_not_attempted':len(repos)-len(todo),'scope':'default branch root registries and manifests; no package downloads, no branch/release enumeration, no execution','package_hashes_verified':False,'ios_compatibility_verified':False})
    (out/'summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False))
    (out/'candidates.json').write_text(json.dumps(groups,indent=2,ensure_ascii=False))
    urls=sorted({f['url'] for r in results for f in r['files'] if f['path']!='manifest.json' and f['status']=='ok'})
    (out/'registry_urls.txt').write_text('\n'.join(urls)+'\n')
    print(json.dumps({k:v for k,v in summary.items() if k not in ('ids','identical_registries')},indent=2,ensure_ascii=False))
if __name__=='__main__': main()
