import json, io, zipfile, hashlib, concurrent.futures
from pathlib import Path
from collections import defaultdict
from scan import request

def inspect(item):
    key, urls = item
    failures=[]
    for url in urls[:4]:
        status, data, _ = request(url)
        if status != 'ok': failures.append([url,status]); continue
        if key.startswith('blob:') and hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()!=key[5:]:
            failures.append([url,'blob mismatch']); continue
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                manifests=[]
                for f in z.infolist():
                    if f.filename.rsplit('/',1)[-1].lower()=='manifest.json' and f.file_size<=262144:
                        m=json.loads(z.read(f)); manifests.append({'path':f.filename,'manifest':m})
                return dict(key=key,url=url,sha256=hashlib.sha256(data).hexdigest(),manifests=manifests,errors=failures)
        except Exception as e: failures.append([url,str(e)])
    return dict(key=key,errors=failures,manifests=[])

def main():
    groups=defaultdict(list); ids=set()
    for line in Path('results/deep.jsonl').open():
        r=json.loads(line)
        for p in r['packages']:
            key='blob:'+p['blob'] if p.get('blob') else 'url:'+p['url']
            if p['url'] not in groups[key]: groups[key].append(p['url'])
        for reg in r['registries']:
            ids.update(e['id'] for e in reg['entries'] if isinstance(e,dict) and isinstance(e.get('id'),str))
    found=defaultdict(list); failed=0; no_manifest=0
    with Path('results/package-audit.jsonl').open('w') as f, concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for i,r in enumerate(pool.map(inspect,groups.items()),1):
            f.write(json.dumps(r,ensure_ascii=False)+'\n'); f.flush()
            failed+= 'sha256' not in r; no_manifest+=not r['manifests']
            for x in r['manifests']:
                m=x['manifest']
                if not isinstance(m,dict): continue
                ident=m.get('id') or m.get('name')
                if isinstance(ident,str): found[ident].append({'url':r['url'],'version':m.get('version'),'sha256':r['sha256']})
            if i%25==0: print(i,len(groups),flush=True)
    Path('results/package-summary.json').write_text(json.dumps(dict(groups=len(groups),failed=failed,no_manifest=no_manifest,registry_ids=sorted(ids),manifest_ids=sorted(found),new_ids=sorted(set(found)-ids),candidates=found),indent=2))
if __name__=='__main__': main()
