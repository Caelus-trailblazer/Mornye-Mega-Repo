import json, time, concurrent.futures
from pathlib import Path
from collections import deque
from urllib.parse import urlencode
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
unavailable=set(state.get("unavailable",[]))
def save():
    tmp=p.with_suffix('.tmp'); tmp.write_text(json.dumps({'repos':list(repos.values()),'pending':list(pending),'expanded_ids':sorted(done),'expanded':len(done),'new':sorted(new),'errors':errors,'broad_search_done':state.get('broad_search_done',False),'unavailable':sorted(unavailable)})); tmp.replace(p)
# Recover broad discovery lost when v4 was cancelled.
if not state.get('broad_search_done'):
    search_ok=True
    for q in ['Mornye in:name,description,readme fork:true','SpotiFLAC in:name,description,readme fork:true','mornye-extension in:name fork:true','spotiflac-extension in:name fork:true']:
        try:
            for r in pages('/search/repositories?'+urlencode({'q':q}),'items'):
                k=str(r['id'])
                if k not in repos and not r.get('private'):
                    repos[k]={'id':k,'name':r['full_name'],'branch':r.get('default_branch') or 'main','fork':r.get('fork'),'sources':['search']}; pending.append(k); new.add(k)
        except Exception as e:
            errors.append([q,str(e)]); search_ok=False
        print('Search',q,'total',len(repos),flush=True)
        time.sleep(3)
    state['broad_search_done']=search_ok
    save()
def budget():
    r,_=api_json('/rate_limit'); c=r['resources']['core']; print('API remaining',c['remaining'],'/',c['limit'],flush=True); return c['remaining']
def forks(k):
    return list(pages('/repos/'+repos[k]['name']+'/forks'))
print('Restored',len(done),'expanded;',len(pending),'pending',flush=True)
deferred=[]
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
            except Exception as e:
                errors.append([repos[k]['name'],str(e)])
                if str(e).startswith('not_found:'): unavailable.add(k)
                else: failed.append(k)
        deferred.extend(failed); pending.extend(deferred); save(); print('Expanded',len(done),'queued',len(pending),'failed batch',len(failed),flush=True)
        if deferred:
            pending=deque(k for k in pending if k not in set(deferred))
        if any("http_403" in str(e[1]) or "http_429" in str(e[1]) for e in errors[-len(failed):]) and failed: break
pending.extend(deferred); pending=deque(dict.fromkeys(pending)); save()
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
(out/'recursive-summary.json').write_text(json.dumps({'total':len(repos),'expanded':len(done),'pending':len(pending),'inspected_success':len(inspected),'inspection_pending':len(repos)-len(inspected),'unavailable':len(unavailable),'errors':errors},indent=2))
