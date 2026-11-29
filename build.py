import argparse, concurrent.futures, hashlib, io, json, re, zipfile
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.parse import urlsplit

OFFICIAL='https://raw.githubusercontent.com/mornyeapp/Mornye-Extension/'
LIMIT=20*1024*1024

def verify(x):
    e=x['entry']; u=e.get('download_url',''); h=e.get('sha256','')
    if x.get('runtime','').lower() not in ('unspecified','javascript','js'): raise ValueError('unsupported runtime')
    p=urlsplit(u)
    if p.scheme!='https' or p.hostname not in ('raw.githubusercontent.com','github.com'): raise ValueError('unsupported host')
    if not re.fullmatch(r'[a-fA-F0-9]{64}',str(h)): raise ValueError('missing declared hash')
    with urlopen(Request(u,headers={'User-Agent':'MornyeRegistryAudit/1'}),timeout=20) as r:
        if urlsplit(r.url).hostname not in ('raw.githubusercontent.com','github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'): raise ValueError('unexpected redirect')
        b=r.read(LIMIT+1)
    if len(b)>LIMIT or hashlib.sha256(b).hexdigest()!=h.lower(): raise ValueError('size or hash mismatch')
    with zipfile.ZipFile(io.BytesIO(b)) as z:
        if sum(i.file_size for i in z.infolist())>LIMIT*4: raise ValueError('expanded size limit')
        m=json.loads(z.read('manifest.json'))
        identity = m.get('id') or m.get('name')
        if identity != e['id'] or str(m.get('version')) != str(e.get('version')):
            raise ValueError(f'manifest mismatch: id={m.get("id")!r}, name={m.get("name")!r}, version={m.get("version")!r}; expected {e["id"]!r}, {e.get("version")!r}')
        if not any(n.endswith('.js') for n in z.namelist()): raise ValueError('no JavaScript')
        if any(n.endswith(('.py','.pyc')) for n in z.namelist()): raise ValueError('Python package')
    return e

def main():
    p=argparse.ArgumentParser();p.add_argument('--input',default='results/candidates.json');p.add_argument('--output',default='registry.json');a=p.parse_args()
    groups=json.loads(Path(a.input).read_text()); report={}; selected=[]
    def process(pair):
        id,items=pair; seen=set(); errors=[]
        def rank(x):
            e=x['entry']; v=tuple(int(i) for i in re.findall(r'\d+',str(e.get('version','')))[:4]); return (x['source'].startswith(OFFICIAL),v)
        official=[x for x in items if x['source'].startswith(OFFICIAL)]
        # Never fall back to a fork for an official ID.
        for x in sorted(official or items,key=rank,reverse=True):
            e=x['entry']; k=(e.get('download_url'),e.get('sha256'),e.get('version'),x.get('runtime'))
            if k in seen: continue
            seen.add(k)
            try: return id,verify(x),{'source':x['source'],'rejected':errors}
            except Exception as ex:
                print(id, str(ex), flush=True)
                errors.append({'source':x['source'],'version':e.get('version'),'reason':str(ex)})
        return id,None,{'rejected':errors}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for id,e,r in pool.map(process,sorted(groups.items())):
            report[id]=r
            if e: selected.append(e)
            print(id, 'accepted' if e else 'excluded',flush=True)
    Path('build-report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False))
    if not selected: raise SystemExit('No verified packages; refusing empty registry')
    Path(a.output).write_text(json.dumps({'extensions':selected},indent=2,ensure_ascii=False)+'\n')
if __name__=='__main__': main()
