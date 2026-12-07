#!/usr/bin/env python3
"""Run finite Python and TLC checks, retaining raw logs and machine summaries."""
from pathlib import Path
import argparse, hashlib, json, re, subprocess, sys, urllib.request
from explore import explore, VARIANTS
ROOT=Path(__file__).resolve().parent
URL='https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar'
SHA256='936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88'

def write_manifest():
 entries={}
 for p in sorted(ROOT.rglob('*')):
  rel=p.relative_to(ROOT)
  if not p.is_file() or {'__pycache__','tlc_states'} & set(rel.parts):continue
  if p.suffix in ('.jar','.pyc') or rel.as_posix()=='results/manifest.json':continue
  data=p.read_bytes()
  entries[rel.as_posix()]={'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}
 (ROOT/'results'/'manifest.json').write_text(json.dumps(entries,indent=2)+'\n')

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--download-tlc',action='store_true');ap.add_argument('--python-only',action='store_true');args=ap.parse_args()
 dest=ROOT/'results';dest.mkdir(exist_ok=True)
 py=[explore(2,v) for v in VARIANTS]
 (dest/'python_results.json').write_text(json.dumps({'model':'VEYRA-D05-D06-finite-0.1','reports':py},indent=2)+'\n')
 for r in py:
  if 'counterexample' in r:
   (dest/f"trace_{r['variant']}.json").write_text(json.dumps(r['counterexample'],indent=2)+'\n')
 fixed=py[0]
 assert fixed['safety_pass'] and not fixed['deadlock_states'] and not fixed['states_without_completion_path']
 assert all((not r['safety_pass']) or r['deadlock_states'] for r in py[1:])
 jar=ROOT/'tla2tools.jar'
 if args.download_tlc and not jar.exists():
  with urllib.request.urlopen(URL,timeout=60) as stream:data=stream.read()
  if hashlib.sha256(data).hexdigest()!=SHA256:raise RuntimeError('TLC dependency hash mismatch')
  jar.write_bytes(data)
 tc=[]
 if not args.python_only:
  if not jar.exists():raise SystemExit('TLC jar absent: rerun with --download-tlc, or use --python-only.')
  if hashlib.sha256(jar.read_bytes()).hexdigest()!=SHA256:raise RuntimeError('TLC dependency hash mismatch')
  for v in VARIANTS:
   cfg=ROOT/f'Lifecycle_{v}.cfg'
   cfg.write_text('CONSTANTS\n  MaxEpochs = 2\n  Bug = '+json.dumps(v)+'\nSPECIFICATION Spec\nINVARIANTS Safety\nPROPERTY EventualCompletion\nCHECK_DEADLOCK TRUE\n')
   cmd=['java','-XX:+UseParallelGC','-Xmx512m','-jar',str(jar),'-workers','1','-seed','123456789','-fp','0','-metadir',str(ROOT/'tlc_states'/v),'-config',str(cfg),'Lifecycle.tla']
   proc=subprocess.run(cmd,cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60)
   output=proc.stdout;(dest/f'tlc_{v}.log').write_text(output)
   noerror='Model checking completed. No error has been found.' in output
   violation=next((x for x in output.splitlines() if x.startswith('Error:')),None)
   m=re.findall(r'([\d,]+) states generated, ([\d,]+) distinct states found, ([\d,]+) states left on queue\.',output)
   last=m[-1] if m else None
   info={'variant':v,'command':cmd,'exit_code':proc.returncode,'completed_without_error':noerror,'error':violation,'states_generated':int(last[0].replace(',','')) if last else None,'distinct_states':int(last[1].replace(',','')) if last else None,'states_left':int(last[2].replace(',','')) if last else None}
   tc.append(info)
   if v=='fixed':assert noerror and info['distinct_states']==fixed['states']
   else:assert violation and ('Invariant Safety is violated' in output or 'Deadlock reached' in output or 'Temporal properties were violated' in output),output
 summary={'model':'VEYRA-D05-D06-finite-0.1','tool':{'release':'v1.7.4','tlc':'2.19 (rev 5a47802)','url':URL,'sha256':SHA256,'workers':1,'seed':123456789,'fingerprint_polynomial_index':0},'python':[{k:v for k,v in x.items() if k not in ('counterexample','action_counts')} for x in py],'tlc':tc,'limitations':['Atomic protocol actions, not AArch64 instruction refinement or weak memory.','Exactly two CPUs, two tasks and two nonwrapping transaction epochs.','One timer IRQ per CPU and one bounded busy-lock event; no failed participants.','SafeRootEligible credited cancellation capsule is a premise; arbitrary kernel resumption is excluded.','Architectural maintenance completion is assumed effective; cache/device behavior is not modeled.','Weak fairness and bounded scripted work underpin EventualCompletion; not general OS liveness.']}
 (dest/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
 write_manifest()
 print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
