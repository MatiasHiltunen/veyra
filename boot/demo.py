"""Build and check the closed boot example with standard-library dependencies."""
import argparse
import json
from pathlib import Path

from .emitter import compile_source
from .admission import ExpectedBoot, verify_for_interface
from .oracle import parse_source


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,default=Path(__file__).parent/'examples'/'add.vboot')
    parser.add_argument('--out',type=Path,required=True)
    args = parser.parse_args(argv)
    if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
        parser.error('output directory must be new or empty')
    source = args.source.read_text(encoding='utf-8')
    artifact = compile_source(source)
    expected = ExpectedBoot(**parse_source(source))
    verdict = verify_for_interface(artifact.elf,artifact.manifest,expected)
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
