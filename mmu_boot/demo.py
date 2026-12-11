"""Build the checked R6 example and its separately compiled native imports."""
import argparse
import json
from pathlib import Path

from native_owner.emitter import compile_source as compile_owner
from call_module.emitter import compile_source as compile_module
from .emitter import compile_source
from .admission import ExpectedMMU, verify_for_interface
from .oracle import parse_source


def main(argv=None):
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,default=root/'mmu_boot/examples/owner.vmb')
    parser.add_argument('--module-source',type=Path,default=root/'mmu_boot/examples/module.vcall')
    parser.add_argument('--owner-source',type=Path,default=root/'native_owner/examples/n8_k64.vow')
    parser.add_argument('--out',type=Path,required=True)
    args = parser.parse_args(argv)
    if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
        parser.error('output directory must be new or empty')
    owner = compile_owner(args.owner_source.read_text(encoding='utf-8'))
    module = compile_module(args.module_source.read_text(encoding='utf-8'),owner.elf,owner.manifest)
    source = args.source.read_text(encoding='utf-8')
    artifact = compile_source(source,module.elf,module.manifest)
    verdict = verify_for_interface(artifact.elf,artifact.manifest,ExpectedMMU(**parse_source(source)))
    if not verdict['accepted']:
        raise SystemExit('generated example rejected: '+str(verdict))
    args.out.mkdir(parents=True,exist_ok=True)
    (args.out/'boot.elf').write_bytes(artifact.elf)
    (args.out/'boot.manifest.json').write_text(json.dumps(artifact.manifest,indent=2)+'\n')
    (args.out/'verification.json').write_text(json.dumps(verdict,indent=2)+'\n')
    print(json.dumps({'status':'accepted','elf_bytes':len(artifact.elf),
                      'output':str(args.out),'interface':verdict['interface']},indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
