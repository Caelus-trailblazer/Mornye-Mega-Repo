import json, threading, concurrent.futures, time
from pathlib import Path
from collections import deque
from urllib.parse import urlencode
import scan, deep_scan

out=Path('results'); out.mkdir(exist_ok=True)
p=out/'recursive-discovery.json'
old=json.loads((out/'discovery.json').read_text())['repos']
state=json.loads(p.read_text()) if p.exists() else {'repos':old,'pending':[str(r['id']) for r in old]}
repos={str(r['id']):r for r in state['repos']}
pending=deque(dict.fromkeys(map(str,state.get('pending',[]))))
done=set(map(str,state.get('expanded_ids',set(repos)-set(pending))))
unavailable=set(map(str,state.get('unavailable',[])))
errors=state.get('errors',[]); new=set(state.get('new',[]))
lock=threading.Lock(); reserve=300
remaining={}; resets={}
original=scan.request

def refresh():
    status,data,_=original(scan.API+'/rate_limit',True)
    if status!='ok': raise RuntimeError('rate_limit: '+status)
    with lock:
        for key,value in json.loads(data)['resources'].items():
            remaining[key]=value['remaining']; resets[key]=value['reset']

def guarded(url,api=False):
    if not api or url.endswith('/rate_limit'): return original(url,api)
    key='code_search' if '/search/code?' in url else ('search' if '/search/' in url else 'core')
    while True:
        with lock:
            n=remaining.get(key,0); reset=resets.get(key,0)
            if n>(reserve if key=='core' else 0):
                remaining[key]=n-1; break
        if key=='core': return 'budget_deferred',None,{}
        delay=max(1,reset-time.time()+2)
        if delay>120: return 'search_budget_deferred',None,{}
        print('Waiting for',key,'quota',round(delay),'seconds',flush=True)
        time.sleep(delay); refresh()
    status,data,headers=original(url,api)
    with lock:
        h={k.lower():v for k,v in headers.items()}
        resource=h.get('x-ratelimit-resource',key)
        if resource==key and 'x-ratelimit-remaining' in h:
            remaining[key]=min(remaining[key],int(h['x-ratelimit-remaining']))
        if resource==key and 'x-ratelimit-reset' in h: resets[key]=int(h['x-ratelimit-reset'])
        if status in ('http_403','http_429'): remaining[key]=0
    return status,data,headers
scan.request=guarded; deep_scan.request=guarded

def budget():
    if 'core' not in remaining: refresh()
    return remaining['core']

def save():
    tmp=p.with_suffix('.tmp'); tmp.write_text(json.dumps(dict(state,repos=list(repos.values()),pending=list(pending),expanded_ids=sorted(done),expanded=len(done),unavailable=sorted(unavailable),errors=errors,new=sorted(new)))); tmp.replace(p)

def add(r,source):
    k=str(r['id'])
    if k not in repos and not r.get('private'):
        repos[k]={'id':k,'name':r['full_name'],'branch':r.get('default_branch') or 'main','fork':r.get('fork'),'sources':[source]}; pending.append(k); new.add(k)

print('Recursive v5.3.1; Core API remaining',budget(),flush=True)
if not state.get('broad_search_done'):
    ok=True
    for q in ['Mornye in:name,description,readme fork:true','SpotiFLAC in:name,description,readme fork:true','mornye-extension in:name fork:true','spotiflac-extension in:name fork:true']:
        if budget()<=reserve: ok=False; break
        try:
            for r in scan.pages('/search/repositories?'+urlencode({'q':q}),'items'): add(r,'search')
        except Exception as e: errors.append([q,str(e)]); ok=False
        save(); time.sleep(3)
    state['broad_search_done']=ok; save()
# Targeted discovery: include independent repositories, not just forks.
queries = [
    'mornye-extension in:name fork:true',
    'spotiflac-extension in:name fork:true',
    '"Mornye" "extension" in:readme fork:true',
    '"SpotiFLAC" "extension" in:readme fork:true',
    '"Mornye" "registry.json" in:readme fork:true',
    '"SpotiFLAC" "sflx" in:readme fork:true',
    '"Mornye" "plugin" in:readme fork:true',
]
completed=set(state.get('v53_queries',[]))
for q in queries:
    if q in completed or budget()<=reserve: continue
    try:
        for r in scan.pages('/search/repositories?'+urlencode({'q':q}),'items'):
            add(r,'v53:'+q)
        completed.add(q)
    except Exception as e:
        errors.append([q,str(e)])
    state['v53_queries']=sorted(completed); save()
    print('Targeted search',q,'total',len(repos),'core',budget(),'search',remaining.get('search'),flush=True)
    time.sleep(3)
for _ in range(len(pending)):
    if budget()<=reserve: break
    k=pending[0]
    try:
        for r in scan.pages('/repos/'+repos[k]['name']+'/forks'): add(r,'recursive')
        done.add(k); pending.popleft()
    except Exception as e:
        errors.append([repos[k]['name'],str(e)])
        if str(e).startswith('not_found:'): unavailable.add(k); pending.popleft()
        else: pending.rotate(-1)
    save()
# Preserve all earlier observations; only successful inspections are skipped.
log=out/'deep.jsonl'; inspected=set()
if log.exists():
    for line in log.open():
        try:
            r=json.loads(line)
            if not r.get('errors'): inspected.add(r['repo'])
        except ValueError: pass
excluded={r['name'] for k,r in repos.items() if k in unavailable or r['name'].lower()=='caelus-trailblazer/mornye-mega-repo'}
todo=[r for r in repos.values() if r['name'] not in inspected|excluded]
todo.sort(key=lambda r:(not any(x in r['name'].lower() for x in ('extension','mornye','spotiflac')),r['name'].lower()))
print('Inspection pending',len(todo),flush=True)
with log.open('a') as f, concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
    for i in range(0,len(todo),2):
        if budget()<=reserve: break
        for r in pool.map(deep_scan.inspect,todo[i:i+2]):
            f.write(json.dumps(r)+'\n'); f.flush()
            if not r.get('errors'): inspected.add(r['repo'])
            print('Inspected',r['repo'],'errors',len(r.get('errors',[])),flush=True)
        print('API remaining (conservative)',budget(),flush=True)
save()
left=sum(r['name'] not in inspected|excluded for r in repos.values())
(out/'recursive-summary.json').write_text(json.dumps({'total':len(repos),'expanded':len(done),'pending':len(pending),'inspected_success':len(inspected),'inspection_pending':left,'unavailable':len(unavailable),'excluded':sorted(excluded),'api_remaining_estimate':budget(),'errors':errors},indent=2))

# Evidence inventory only; never publish or execute discovered code.
evidence={}
for line in log.open():
    try: r=json.loads(line)
    except ValueError: continue
    e=evidence.setdefault(r['repo'],{'registries':{},'packages':{},'errors':[]})
    for reg in r.get('registries',[]):
        e['registries'][reg['url']]=reg
    for pkg in r.get('packages',[]):
        e['packages'][pkg['url']]=pkg
    e['errors']=r.get('errors',[])
for name,e in evidence.items():
    e['registries']=list(e['registries'].values()); e['packages']=list(e['packages'].values())
    e['status']='candidate' if e['registries'] or e['packages'] else ('incomplete' if e['errors'] else 'no_package_evidence')
(out/'v53-evidence.json').write_text(json.dumps(evidence,ensure_ascii=False,indent=2))
