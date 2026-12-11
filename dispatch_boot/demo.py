"""Build and independently admit the fixed R10 example without test dependencies."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from .emitter import compile_source
from .admission import ExpectedDispatch,verify_for_interface
from .oracle import parse_source


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--source',type=Path,default=Path(__file__).parent/'examples/two_tasks.vdispatch')
    p.add_argument('--out',type=Path,required=True)
    args=p.parse_args()
    if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
        p.error('output directory must be new or empty')
    source=args.source.read_text(encoding='utf-8');a=compile_source(source)
    verdict=verify_for_interface(a.elf,a.manifest,ExpectedDispatch(**parse_source(source)))
    if verdict.get('accepted') is not True:raise SystemExit(json.dumps(verdict,indent=2))
    args.out.mkdir(parents=True,exist_ok=True)
    (args.out/'boot.elf').write_bytes(a.elf)
    (args.out/'boot.manifest.json').write_text(json.dumps(a.manifest,indent=2)+'\n')
    (args.out/'admission.json').write_text(json.dumps(verdict,indent=2)+'\n')
    (args.out/'source.vdispatch').write_text(source)
    print(json.dumps(dict(status='accepted',elf_bytes=len(a.elf),output=str(args.out),interface=verdict['interface']),indent=2))


if __name__=='__main__':main()
