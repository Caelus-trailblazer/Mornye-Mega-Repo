import json, concurrent.futures, re
from pathlib import Path
from urllib.parse import quote
from scan import api_json, pages, request
from collections import Counter

def inspect(repo):
    name=repo['name']; out={'repo':name,'registries':[],'packages':[],'errors':[]}; base='/repos/'+name
    try: branches=list(pages(base+'/branches'))
    except Exception as e: out['errors'].append(str(e)); branches=[]
    seen=set()
    for b in branches:
        sha=b['commit']['sha']
        if sha in seen: continue
        seen.add(sha)
        try:
            tree,_=api_json(base+'/git/trees/'+sha+'?recursive=1')
            if tree.get('truncated'): out['errors'].append('truncated tree '+sha)
            for f in tree.get('tree',[]):
                if f.get('type')!='blob': continue
                p=f['path']; url='https://raw.githubusercontent.com/'+name+'/'+sha+'/'+quote(p)
                if p.lower().endswith(('.sflx','.spotiflac-ext')): out['packages'].append({'url':url,'blob':f['sha'],'path':p})
                elif re.fullmatch(r'registry[^/]*\.json',p.rsplit('/',1)[-1],re.I):
                    s,raw,_=request(url)
                    if s!='ok': out['errors'].append(url+': '+s); continue
                    try:
                        entries=json.loads(raw)['extensions']
                        if not isinstance(entries,list): raise ValueError('invalid extensions')
                        out['registries'].append({'url':url,'entries':entries})
                    except Exception as e: out['errors'].append(url+': '+str(e))
        except Exception as e: out['errors'].append(str(e))
    try:
        for r in pages(base+'/releases'):
            for a in r.get('assets',[]):
                if a['name'].lower().endswith(('.sflx','.spotiflac-ext')): out['packages'].append({'url':a['browser_download_url'],'digest':a.get('digest'),'path':a['name']})
    except Exception as e: out['errors'].append(str(e))
    return out

def main():
    repos=json.loads(Path('results/discovery.json').read_text())['repos']; ids=Counter(); missing=set(); packages=set(); errors=0
    with Path('results/deep.jsonl').open('w') as f, concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for i,r in enumerate(pool.map(inspect,repos),1):
            f.write(json.dumps(r,ensure_ascii=False)+'\n'); f.flush(); errors+=len(r['errors'])
            for p in r['packages']: packages.add(p['url'])
            for reg in r['registries']:
                for e in reg['entries']:
                    if isinstance(e,dict) and isinstance(e.get('id'),str):
                        ids[e['id']]+=1
                        if not re.fullmatch(r'[a-fA-F0-9]{64}',str(e.get('sha256',''))): missing.add(e['id'])
            if i%25==0 or i==len(repos): print(i,len(repos),flush=True)
    Path('results/deep-summary.json').write_text(json.dumps({'ids':dict(ids),'missing_hash_ids':sorted(missing),'package_urls':len(packages),'errors':errors,'repos':len(repos)},indent=2))
if __name__=='__main__': main()
