import json, time, concurrent.futures
from pathlib import Path
from collections import deque
from scan import pages, api_json
from deep_scan import inspect

out=Path('results'); out.mkdir(exist_ok=True)
p=out/'recursive-discovery.json'
old=json.loads((out/'discovery.json').read_text())['repos']
state=json.loads(p.read_text()) if p.exists() else {'repos':old,'pending':[str(r['id']) for r in old],'errors':[],'new':[]}
repos={str(r['id']):r for r in state['repos']}; pending=deque(map(str,state['pending'])); errors=state.get('errors',[])
# Older checkpoints counted failed requests as expanded. Retry those too.
byname={r['name']:k for k,r in repos.items()}
if 'expanded_ids' not in state:
    pending.extend(byname[e[0]] for e in errors if isinstance(e,list) and e[0] in byname)
pending=deque(dict.fromkeys(pending)); done=set(state.get('expanded_ids',set(repos)-set(pending))); new=set(state.get('new',[])); done-=set(pending)
def save():
    tmp=p.with_suffix('.tmp'); tmp.write_text(json.dumps({'repos':list(repos.values()),'pending':list(pending),'expanded_ids':sorted(done),'expanded':len(done),'new':sorted(new),'errors':errors})); tmp.replace(p)
def budget():
    r,_=api_json('/rate_limit'); c=r['resources']['core']; print('API remaining',c['remaining'],'/',c['limit'],flush=True); return c['remaining']
def forks(k):
    return list(pages('/repos/'+repos[k]['name']+'/forks'))
print('Restored',len(done),'expanded;',len(pending),'pending',flush=True)
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    while pending:
        if budget()<40: break
        batch=[pending.popleft() for _ in range(min(20,len(pending)))]; failed=[]
        for k,f in zip(batch,[pool.submit(forks,k) for k in batch]):
            try:
                for r in f.result():
                    i=str(r['id'])
                    if i not in repos and not r.get('private'):
                        repos[i]={'id':i,'name':r['full_name'],'branch':r.get('default_branch','main'),'fork':r.get('fork'),'sources':['recursive']}; pending.append(i); new.add(i)
                done.add(k)
            except Exception as e: errors.append([repos[k]['name'],str(e)]); failed.append(k)
        pending.extend(failed); save(); print('Expanded',len(done),'queued',len(pending),'failed batch',len(failed),flush=True)
        if failed: break
save()
log=out/'deep.jsonl'; inspected=set()
if log.exists():
    for line in log.open():
        try:
            r=json.loads(line)
            if not r.get('errors'): inspected.add(r['repo'])
        except ValueError: pass
# Inspect every discovered repository not already successfully inspected.
todo=[r for r in repos.values() if r['name'] not in inspected]
print('Inspection pending',len(todo),flush=True)
with log.open('a') as f, concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    for i in range(0,len(todo),8):
        if budget()<100: break
        for r in pool.map(inspect,todo[i:i+8]):
            f.write(json.dumps(r)+'\n'); f.flush()
            if not r.get('errors'): inspected.add(r['repo'])
            print('Inspected',r['repo'],'errors',len(r.get('errors',[])),flush=True)
(out/'recursive-summary.json').write_text(json.dumps({'total':len(repos),'expanded':len(done),'pending':len(pending),'inspected_success':len(inspected),'inspection_pending':len(repos)-len(inspected),'errors':errors},indent=2))
