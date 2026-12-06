#!/usr/bin/env python3
"""Static evidence audit; never executes downloaded extensions."""
import collections, concurrent.futures, hashlib, io, json, re, urllib.request, zipfile
from urllib.parse import urlsplit
from pathlib import Path
R=Path('results'); O=Path('functional-results'); O.mkdir(exist_ok=True)
LIMIT=32*1024*1024
CODE={'.js','.mjs','.cjs','.ts','.py','.wasm','.json','.html','.css','.jsx','.tsx','.lua','.so','.dll','.dylib','.bin'}
COSMETIC={'displayName','description','author','homepage','icon','version','changelog','license','repository','name','id'}
def digest(b): return hashlib.sha256(b).hexdigest()
def stable(x): return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'))
def version(x):
 s=str(x or ''); return tuple(map(int,s.split('.'))) if re.fullmatch(r'\d+(?:\.\d+)*',s) else ()
def features(m):
 f=set()
 for k in ('type','requiredRuntimeFeatures'):
  v=m.get(k,[]); f.update(k+':'+str(x) for x in (v if isinstance(v,list) else [v]))
 for k in ('capabilities','permissions'):
  v=m.get(k,{})
  if isinstance(v,dict):
   for a,b in v.items():
    if b is True: f.add(k+':'+a)
    elif isinstance(b,list): f.update(k+':'+a+':'+str(x) for x in b)
 for k in ('settings','qualityOptions'):
  for x in m.get(k,[]) if isinstance(m.get(k),list) else []:
   if isinstance(x,dict): f.add(k+':'+str(x.get('key',x.get('id',''))))
 for k in ('searchBehavior','urlHandler'):
  v=m.get(k,{})
  if isinstance(v,dict) and v.get('enabled'): f.add(k+':enabled')
 return f

def allowed(url):
 try:
  u=urlsplit(url)
  return u.scheme=='https' and u.hostname in {'github.com','raw.githubusercontent.com','objects.githubusercontent.com','release-assets.githubusercontent.com','github-releases.githubusercontent.com','media.githubusercontent.com'} and u.port in {None,443} and not u.username and not u.password
 except (ValueError, TypeError): return False
class SafeRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self, req, fp, code, msg, headers, newurl):
  if not allowed(newurl): raise ValueError('redirect outside allowed GitHub hosts')
  return super().redirect_request(req,fp,code,msg,headers,newurl)
OPENER=urllib.request.build_opener(SafeRedirect())
def inspect(item):
 key,urls,expected=item; errors=[]
 for url in urls:
  try:
   if not allowed(url): raise ValueError('external URL requires manual review')
   with OPENER.open(urllib.request.Request(url,headers={'User-Agent':'Mornye-static-audit'}),timeout=20) as r: data=r.read(LIMIT+1)
   if len(data)>LIMIT: raise ValueError('download too large')
   sha=digest(data)
   if expected and sha!=expected: raise ValueError('SHA256 mismatch')
   if key.startswith('blob:') and hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()!=key[5:]: raise ValueError('git blob mismatch')
   with zipfile.ZipFile(io.BytesIO(data)) as z:
    files=[x for x in z.infolist() if not x.is_dir()]
    if len(files)>3000 or sum(x.file_size for x in files)>64*1024*1024: raise ValueError('archive limits')
    if len({x.filename for x in files})!=len(files): raise ValueError('duplicate archive paths')
    manifests=[x for x in files if x.filename.rsplit('/',1)[-1].lower()=='manifest.json']
    if len(manifests)!=1: raise ValueError('expected exactly one manifest')
    m=json.loads(z.read(manifests[0])); ident=m.get('id') or m.get('name')
    if not isinstance(ident,str) or not ident: raise ValueError('missing ID')
    root=manifests[0].filename.rpartition('/')[0]; payload={}; executable={}; other={}; tokens=set()
    for x in files:
     p=x.filename.removeprefix(root+'/') if root else x.filename
     if x==manifests[0]: continue
     b=z.read(x); payload[p]=digest(b); ext=Path(p).suffix.lower()
     if ext in CODE:
      executable[p]=digest(b)
      if ext in {'.js','.mjs','.cjs','.ts','.py','.jsx','.tsx','.lua'}:
       t=re.findall(r'[A-Za-z_$][\w$]*|\d+|[^\s]',b.decode('utf-8','replace'))
       tokens.update(digest(' '.join(t[i:i+5]).encode())[:16] for i in range(max(0,len(t)-4)))
     else: other[p]=digest(b)
    semantic={k:v for k,v in m.items() if k not in COSMETIC}
    return dict(key=key,url=url,urls=urls,sha256=sha,id=ident,version=m.get('version'),manifest=m,features=sorted(features(m)),payload=payload,code=executable,other=other,signature=digest(stable([semantic,payload]).encode()),tokens=sorted(tokens),errors=errors)
  except Exception as e: errors.append([url,str(e)])
 return dict(key=key,urls=urls,errors=errors,status='unreadable')

def classify(rows):
 good=[r for r in rows if 'signature' in r]; token_sets={r['key']:set(r['tokens']) for r in good}; good.sort(key=lambda r:(version(r['version']),r['sha256']),reverse=True)
 exact={}; semantic={}; unique=[]; byid=collections.defaultdict(list)
 for r in good:
  s=r['sha256']; sig=r['signature']; ident=r['id']
  if s in exact: r.update(status='exact_copy',reference=exact[s]['key']); continue
  exact[s]=r
  if sig in semantic: r.update(status='metadata_or_repack_copy',reference=semantic[sig]['key']); continue
  semantic[sig]=r; unique.append(r); byid[ident].append(r)
 for r in unique:
  peers=[p for p in unique if p is not r]; a=token_sets[r['key']]; scored=[]
  for p in peers:
   b=token_sets[p['key']]; intersection=len(a&b) if a and b else 0; sim=intersection/(len(a)+len(b)-intersection) if intersection else 0
   if p['id']==r['id'] or sim>=.65 or (r['code'] and r['code']==p['code']): scored.append((sim,p))
  scored.sort(key=lambda x:x[0],reverse=True)
  r['comparisons']=[]
  for sim,p in scored[:8]:
   added=sorted(set(r['features'])-set(p['features'])); removed=sorted(set(p['features'])-set(r['features']))
   changed=sorted(k for k in set(r['payload'])|set(p['payload']) if r['payload'].get(k)!=p['payload'].get(k))
   r['comparisons'].append(dict(reference=p['key'],id=p['id'],version=p['version'],similarity=round(sim,4),added_features=added,removed_features=removed,changed_files=changed))
  same=byid[r['id']]; newer=[p for p in same if version(p['version']) and version(r['version']) and version(p['version'])>version(r['version'])]
  if not r['code']: status='review_no_code'
  elif any(p['code']==r['code'] for _,p in scored): status='review_same_code_changed_manifest_or_assets'
  elif newer: status='review_older_version_or_fork'
  elif len(same)>1: status='review_functional_variant'
  elif scored: status='review_cross_id_similarity'
  else: status='standalone_candidate'
  r['status']=status
 return rows

def main():
 groups=collections.defaultdict(list); expected={}; registry_entries=[]
 for line in (R/'deep.jsonl').open():
  record=json.loads(line)
  for reg in record.get('registries',[]):
   registry_entries.extend(reg.get('entries',[]))
  for p in record.get('packages',[]):
   k='blob:'+p['blob'] if p.get('blob') else 'url:'+p['url']; groups[k].append(p['url'])
 for line in (R/'package-audit.jsonl').open():
  p=json.loads(line); k=p['key']; groups[k].extend([p['url']] if p.get('url') else []); expected[k]=p.get('sha256')
 # Include registry-only entries, retaining their declared checksum as a separate claim.
 by_sha={sha:k for k,sha in expected.items() if isinstance(sha,str) and re.fullmatch(r'[0-9a-f]{64}',sha)}
 known_urls={url for urls in groups.values() for url in urls}
 for e in registry_entries:
  if not isinstance(e,dict): continue
  url=e.get('download_url'); sha=e.get('sha256')
  if not isinstance(url,str) or not url: continue
  if isinstance(sha,str) and re.fullmatch(r'[0-9a-fA-F]{64}',sha):
   sha=sha.lower(); k=by_sha.get(sha,'sha256:'+sha); groups[k].append(url); expected[k]=sha; by_sha[sha]=k
  elif url not in known_urls: groups['url:'+url].append(url)
 items=[(k,list(dict.fromkeys(u)),expected.get(k)) for k,u in groups.items() if u]
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
  rows=[]
  for i,r in enumerate(pool.map(inspect,items),1):
   rows.append(r)
   if i%10==0: print(f'{i}/{len(items)}',flush=True)
 classify(rows)
 for r in rows: r.pop('tokens',None)
 (O/'audit.json').write_text(json.dumps(rows,indent=2,ensure_ascii=False))
 counts=collections.Counter(r['status'] for r in rows)
 summary=dict(total=len(rows),counts=dict(counts),verified_functional_count=None,ids=sorted({r['id'] for r in rows if 'id' in r}))
 (O/'summary.json').write_text(json.dumps(summary,indent=2)); print(json.dumps(summary,indent=2))
 (O/'review.json').write_text(json.dumps([r for r in rows if r['status'].startswith('review') or r['status']=='standalone_candidate'],indent=2,ensure_ascii=False))
if __name__=='__main__': main()
