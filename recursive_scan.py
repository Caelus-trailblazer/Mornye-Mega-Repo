import json, threading, concurrent.futures, time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from collections import deque
from urllib.parse import urlencode
import scan, deep_scan

out=Path('results'); out.mkdir(exist_ok=True)
p=out/'recursive-discovery.json'
old=json.loads((out/'discovery.json').read_text())['repos'] if (out/'discovery.json').exists() else []
state=json.loads(p.read_text()) if p.exists() else {'repos':old,'pending':[str(r['id']) for r in old]}
repos={str(r['id']):r for r in state['repos']}
pending=deque(dict.fromkeys(map(str,state.get('pending',[]))))
done=set(map(str,state.get('expanded_ids',set(repos)-set(pending))))
unavailable=set(map(str,state.get('unavailable',[])))
errors=state.get('errors',[])[-2000:]; new=set(state.get('new',[]))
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

# v5.4: time-bounded discovery and fair refresh of known repositories.
NOW=datetime.now(timezone.utc)
STAMP=NOW.isoformat()
DAY=86400
meta=state.setdefault('v54',{})
search_times=meta.setdefault('search_times',{})
checked=meta.setdefault('checked',{})
attempts=meta.setdefault('attempts',{})
fork_times=meta.setdefault('fork_times',{})
new_this_run=set(); changed=set(); counters={'search_completed':0,'search_failed':0,'new_repos':0,'refreshed_success':0,'new_inspected_success':0,'inspection_failed':0,'fork_expanded':0}

def age(value):
    if not value: return float('inf')
    try: return max(0,(NOW-datetime.fromisoformat(value.replace('Z','+00:00'))).total_seconds())
    except (ValueError,TypeError,AttributeError): return float('inf')

def add(r,source):
    if r.get('private') or not r.get('full_name') or r['full_name'].lower()=='caelus-trailblazer/mornye-mega-repo': return
    k=str(r['id']); existing=repos.get(k)
    if existing is None:
        existing=repos[k]={'id':k,'name':r['full_name'],'branch':r.get('default_branch') or 'main','fork':r.get('fork'),'sources':[]}
        if k not in pending: pending.append(k)
        new.add(k); new_this_run.add(k); counters['new_repos']+=1
    if source not in existing['sources']: existing['sources'].append(source)
    # Search and fork results contain pushed_at; use it only as a hint, not a commit proof.
    pushed=r.get('pushed_at'); previous=existing.get('pushed_at')
    if pushed and (not previous or pushed>previous): existing['pushed_at']=pushed
    if existing.get('pushed_at') and existing['pushed_at']!=checked.get(k,{}).get('pushed_at'): changed.add(k)
    if existing['name']!=r['full_name'] or existing.get('branch')!= (r.get('default_branch') or 'main'):
        checked.pop(k,None); changed.add(k)
    existing.update(name=r['full_name'],branch=r.get('default_branch') or 'main',fork=r.get('fork'))
    if k in unavailable:
        unavailable.discard(k)
        if k not in done and k not in pending: pending.append(k)

# Reconstruct successful historical observations. Old entries have unknown age.
log=out/'deep.jsonl'; inspected=set(); evidence_names=set(); observed=set()
if log.exists():
    for line in log.open():
        try:
            r=json.loads(line); name=r['repo']; observed.add(name)
            if not r.get('errors'): inspected.add(name)
            if r.get('registries') or r.get('packages'): evidence_names.add(name)
        except (ValueError,KeyError,TypeError): pass

changed.update(k for k,r in repos.items() if r.get('pushed_at') and r['pushed_at'] != checked.get(k,{}).get('pushed_at'))
print('Recursive v5.4; Core API remaining',budget(),flush=True)
queries=[
    'mornye-extension in:name fork:true',
    'spotiflac-extension in:name fork:true',
    '"Mornye" "extension" in:readme fork:true',
    '"SpotiFLAC" "extension" in:readme fork:true',
    '"Mornye" "registry.json" in:readme fork:true',
    '"SpotiFLAC" "sflx" in:readme fork:true',
    '"Mornye" "plugin" in:readme fork:true',
    'Mornye in:name,description fork:true',
    'SpotiFLAC in:name,description fork:true',
    '"Mornye" "sflx" in:readme fork:true',
]
# Repeat recent searches every day, with a 14-day overlap. A broader query
# rotates in each run to find old independent repositories as well.
since=(NOW-timedelta(days=14)).date().isoformat()
search_plan=[('recent:'+q,q+' pushed:>='+since,DAY) for q in queries]
broad=sorted(queries,key=lambda q:(-age(search_times.get('broad:'+q)),q))[:2]
search_plan += [('broad:'+q,q,7*DAY) for q in broad]
for key,q,interval in search_plan:
    if age(search_times.get(key))<interval: continue
    if remaining.get('search',0)<=0:
        refresh()
    try:
        for r in scan.pages('/search/repositories?'+urlencode({'q':q,'sort':'updated','order':'desc'}),'items'): add(r,'v54:'+key)
        search_times[key]=STAMP; counters['search_completed']+=1
    except Exception as e:
        # A capped or incomplete search still contributes its partial discoveries.
        errors.append([key,str(e)]); counters['search_failed']+=1
        if 'search cap' in str(e): search_times[key]=STAMP
    save(); print('Search',key,'total',len(repos),flush=True); time.sleep(2)

# Refresh the official fork list and known seed roots on a rotating weekly schedule.
# Limit this phase so hundreds of old fork trees cannot block package inspection.
initial_budget=budget(); usable=max(0,initial_budget-reserve)
fork_floor=reserve+int(usable*.80)
seed_names={x.lower() for x in getattr(scan,'SEEDS',[])}
roots=[k for k,r in repos.items() if r['name'].lower() in seed_names and k not in unavailable and age(fork_times.get(k))>=7*DAY]
roots.sort(key=lambda k:(repos[k]['name'].lower()!=getattr(scan,'ROOT','').lower(),-age(fork_times.get(k))))
for k in roots[:6]:
    if budget()<=fork_floor: break
    try:
        for r in scan.pages('/repos/'+repos[k]['name']+'/forks?sort=newest'): add(r,'v54:seed_forks')
        fork_times[k]=STAMP
    except Exception as e: errors.append([repos[k]['name'],str(e)])
    save()
for _ in range(len(pending)):
    if budget()<=fork_floor: break
    k=pending[0]
    if k not in repos: pending.popleft(); continue
    try:
        for r in scan.pages('/repos/'+repos[k]['name']+'/forks'): add(r,'recursive')
        done.add(k); pending.popleft(); fork_times[k]=STAMP; counters['fork_expanded']+=1
    except Exception as e:
        errors.append([repos[k]['name'],str(e)])
        if str(e).startswith('not_found:'): unavailable.add(k); pending.popleft()
        else: pending.rotate(-1)
    save()

# Different queues preserve both discovery coverage and update coverage.
def eligible(k):
    r=repos[k]; return k not in unavailable and r['name'].lower()!='caelus-trailblazer/mornye-mega-repo'
def priority(k):
    r=repos[k]; return (age(attempts.get(k))<DAY, r['name'] not in evidence_names, r['name'].lower() not in seed_names, not any(x in r['name'].lower() for x in ('extension','mornye','spotiflac')), -age(attempts.get(k)),r['name'].lower())
def due(k):
    r=repos[k]; previous=checked.get(k,{})
    ttl=3*DAY if r['name'] in evidence_names or r['name'].lower() in seed_names else 30*DAY
    return k in changed or age(previous.get('at'))>=ttl
fresh=[k for k in repos if eligible(k) and repos[k]['name'] not in inspected]
refresh_queue=[k for k in repos if eligible(k) and repos[k]['name'] in inspected and due(k)]
fresh.sort(key=priority)
refresh_queue.sort(key=lambda k:(age(attempts.get(k))<DAY, k not in changed, *priority(k)))
print('Inspection queues: new/incomplete',len(fresh),'refresh',len(refresh_queue),flush=True)
processed=set()

def inspect_one(k):
    repo=dict(repos[k]); result=deep_scan.inspect(repo)
    result.update(repo_id=k,inspected_at=STAMP,pushed_at=repo.get('pushed_at'))
    return k,result

def run_queue(queue,floor,pool,f):
    for i in range(0,len(queue),2):
        if budget()<=floor: break
        batch=[k for k in queue[i:i+2] if k not in processed]
        if not batch: continue
        for k,r in pool.map(inspect_one,batch):
            processed.add(k); attempts[k]=STAMP
            f.write(json.dumps(r,ensure_ascii=False)+'\n'); f.flush()
            if not r.get('errors'):
                counters['refreshed_success' if r['repo'] in inspected else 'new_inspected_success']+=1
                inspected.add(r['repo']); checked[k]={'at':STAMP,'pushed_at':r.get('pushed_at')}
                changed.discard(k)
            else: counters['inspection_failed']+=1
            print('Inspected',r['repo'],'errors',len(r.get('errors',[])),'core',budget(),flush=True)
        save()

with log.open('a') as f, concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
    # Give refresh half the remaining usable Core quota; then new repos; then spillover.
    midpoint=reserve+max(0,budget()-reserve)//2
    run_queue(refresh_queue,midpoint,pool,f)
    run_queue(fresh,reserve,pool,f)
    run_queue(refresh_queue,reserve,pool,f)
meta['last_run']=STAMP; save()
excluded={r['name'] for k,r in repos.items() if not eligible(k)}
left=sum(eligible(k) and r['name'] not in inspected for k,r in repos.items())
summary={'scanner_version':'5.4','total':len(repos),'expanded':len(done),'pending':len(pending),'inspected_success':sum(eligible(k) and r['name'] in inspected for k,r in repos.items()),'inspection_pending':left,'refresh_pending':sum(eligible(k) and r['name'] in inspected and due(k) for k,r in repos.items()),'unavailable':len(unavailable),'excluded':sorted(excluded),'api_remaining_estimate':budget(),'errors':errors[-2000:],**counters}
(out/'recursive-summary.json').write_text(json.dumps(summary,indent=2))
print(json.dumps({k:v for k,v in summary.items() if k not in ('errors','excluded')}),flush=True)

# Historical evidence remains available. The package/functional scanners read deep.jsonl.
evidence={}
for line in log.open():
    try: r=json.loads(line)
    except ValueError: continue
    e=evidence.setdefault(r['repo'],{'registries':{},'packages':{},'errors':[]})
    for reg in r.get('registries',[]): e['registries'][reg['url']]=reg
    for pkg in r.get('packages',[]): e['packages'][pkg['url']]=pkg
    e['errors']=r.get('errors',[])
    if r.get('inspected_at'): e['last_attempt']=r['inspected_at']
for name,e in evidence.items():
    e['registries']=list(e['registries'].values()); e['packages']=list(e['packages'].values())
    e['status']='candidate' if e['registries'] or e['packages'] else ('incomplete' if e['errors'] else 'no_package_evidence')
(out/'v53-evidence.json').write_text(json.dumps(evidence,ensure_ascii=False,indent=2))
