import json,time
from pathlib import Path
from collections import deque
from urllib.parse import urlencode
from scan import pages,api_json,SEEDS
from deep_scan import inspect

out=Path('results'); out.mkdir(exist_ok=True)
old=json.loads((out/'discovery.json').read_text())['repos']
repos={str(r['id']):r for r in old}; queue=deque(repos); errors=[]; expanded=set(); new=set()
def add(r):
    if r.get('private'): return
    k=str(r['id'])
    if k not in repos:
        repos[k]={'id':k,'name':r['full_name'],'branch':r.get('default_branch','main'),'fork':r.get('fork'),'sources':['recursive']}; queue.append(k); new.add(k)
for q in ['Mornye in:name,description,readme fork:true','SpotiFLAC in:name,description,readme fork:true','mornye-extension in:name fork:true','spotiflac-extension in:name fork:true']:
    try:
        for r in pages('/search/repositories?'+urlencode({'q':q}),'items'): add(r)
    except Exception as e: errors.append([q,str(e)])
    time.sleep(3)
while queue:
    k=queue.popleft(); r=repos[k]; name=r['name']
    if k in expanded: continue
    expanded.add(k)
    try:
        for f in pages('/repos/'+name+'/forks'): add(f)
    except Exception as e: errors.append([name,str(e)])
    if len(expanded)%50==0: print('Expanded',len(expanded),'queued',len(queue),flush=True)
    (out/'recursive-discovery.json').write_text(json.dumps({'repos':list(repos.values()),'new':sorted(new),'expanded':len(expanded),'pending':list(queue),'errors':errors}))
    if len(expanded)>=2500: break
with (out/'deep.jsonl').open('a') as f:
    for k in sorted(new):
        try: f.write(json.dumps(inspect(repos[k]))+'\n'); f.flush()
        except Exception as e: errors.append([repos[k]['name'],str(e)])
(out/'recursive-summary.json').write_text(json.dumps({'old':len(old),'total':len(repos),'new':len(new),'expanded':len(expanded),'pending':len(queue),'errors':errors},indent=2))
