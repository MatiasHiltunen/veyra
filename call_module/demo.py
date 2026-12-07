"""Build and check the fixed R4 example; the output uses an internal test ABI."""
import argparse
import json
from pathlib import Path

from native_owner.emitter import compile_source as compile_owner
from .emitter import compile_source
from .admission import ExpectedInterface, verify_for_interface

ROOT=Path(__file__).resolve().parents[1]


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,required=True,help='new or empty output directory')
    args=parser.parse_args(argv)
    if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
        parser.error('output directory must be new or empty')
    child=compile_owner((ROOT/'native_owner/examples/n8_k64.vow').read_text(encoding='utf-8'))
    caller=compile_source((ROOT/'call_module/examples/caller.vcall').read_text(encoding='utf-8'),
                          child.elf,child.manifest)
    # This expectation is pinned to the checked-in example source, not read
    # back from the candidate's manifest or verification result.
    verdict=verify_for_interface(caller.elf,caller.manifest,ExpectedInterface(8,64,128,176))
    if not verdict['accepted']:
        raise RuntimeError('example did not verify: '+repr(verdict.get('reasons')))
    args.out.mkdir(parents=True,exist_ok=True)
    (args.out/'caller.elf').write_bytes(caller.elf)
    for name,value in [('caller.manifest.json',caller.manifest),('verification.json',verdict)]:
        (args.out/name).write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'status':'verified','output':str(args.out.resolve()),'elf_bytes':len(caller.elf),
                      'interface':verdict['interface'],'internal_abi_only':True},indent=2))
    return 0


if __name__=='__main__':
    raise SystemExit(main())
