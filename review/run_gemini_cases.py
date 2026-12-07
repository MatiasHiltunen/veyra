#!/usr/bin/env python3
"""Run Gemini's unchanged contribution in an isolated target-root interpreter.

This driver preserves the contribution's raw stdout separately. Supplemental
contract-binding checks are our tests, not edits to Gemini's submitted cases.
No source or result file is written into the target root when it is a baseline.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "adversarial_cases.py"
SCRIPT_SHA256 = "810bc7cd8608c157cfd7099a3104e43d953c889213d8bfe09e8c80c2896d89da"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inputs(target):
    names = ["spike/checker.py", "native_owner/examples/n8_k64.vow",
             "native_owner/examples/generated/n8_k64.elf",
             "native_owner/examples/generated/n8_k64.manifest.json"]
    names += [p.relative_to(target).as_posix()
              for p in sorted((target / "native_owner").glob("*.py"))]
    return {name: {"bytes": len((target / name).read_bytes()),
                   "sha256": sha((target / name).read_bytes())} for name in names}


BOOTSTRAP = """
from pathlib import Path
import sys
script=Path(sys.argv[1])
target=Path(sys.argv[2])
sys.dont_write_bytecode=True
exec(compile(script.read_text(encoding='utf-8'),str(script),'exec'),
     {'__file__':str(target/'adversarial_cases.py'),'__name__':'__main__'})
"""

SUPPLEMENT = """
from pathlib import Path
import copy,hashlib,json,sys
script=Path(sys.argv[1]);target=Path(sys.argv[2]);mode=sys.argv[3]
sys.dont_write_bytecode=True
g={'__file__':str(target/'adversarial_cases.py'),'__name__':'gemini_supplement'}
exec(compile(script.read_text(encoding='utf-8'),str(script),'exec'),g)
base=(target/'native_owner/examples/generated/n8_k64.elf').read_bytes()
m=json.loads((target/'native_owner/examples/generated/n8_k64.manifest.json').read_text())
original=copy.deepcopy(m)
code=g['patch_imm12'](g['patch_imm12'](base,m['labels']['take'],4),m['labels']['loop'],4)
m['N']=4
assert g['verify_image'](code,m)['accepted']
text=(target/'native_owner/examples/n8_k64.vow').read_text().replace('slots 8','slots 4')
arena=g['make_arena'](4,64,15,permutation=[2,0,3,1])
probes=[];kwargs={}
if mode=='fixed':
 from admission import ExpectedInterface,verify_for_interface
 kwargs['expected_interface']=ExpectedInterface(4,64,128)
for index in (0,3,4,5):
 ref=g['evaluate'](text,arena,index,7,128)
 nat=g['execute'](code,m,arena,index,7,extent=128,**kwargs)
 assert all(nat[k]==ref[k] for k in ('status','result','failure','released','data'))
 probes.append({'index':index,'failure':nat['failure'],'released':nat['released'],
                'matches_new_N4_source_and_arena':True,
                'final_arena_sha256':hashlib.sha256(nat['data']).hexdigest()})
out={'scope':'Supplemental cases authored for this reproduction; not Gemini script edits',
     'changed_N4_image_under_N4_contract':probes,
     'interpretation':'A5 changes the entry contract. An N8 arena is outside its N4 typed precondition.'}
if mode=='fixed':
 old=verify_for_interface(code,m,ExpectedInterface(8,64,128))
 assert not old['accepted']
 big=copy.deepcopy(original);big['B']=1048576
 assert g['verify_image'](base,big)['accepted']
 bound=verify_for_interface(base,big,ExpectedInterface(8,64,128))
 assert not bound['accepted']
 keys=('accepted','image_accepted','reasons','rejection_stage','interface_admission','decoded_constants','frame')
 out['old_N8_caller_rejected']={key:old[key] for key in keys if key in old}
 out['old_B128_caller_rejected']={key:bound[key] for key in keys if key in bound}
else:
 out['caller_pin_API']='absent in baseline'
print(json.dumps(out,indent=2))
"""


def assertions(report, mode):
    cases = report["phase_a_mutations"]
    assert len(cases) == 10
    by_id = {entry["case"].split("_", 1)[0]: entry for entry in cases}
    rejected = {"A1", "A2", "A8", "A9"}
    if mode == "fixed":
        rejected |= {"A3", "A4"}
    for ident, entry in by_id.items():
        assert entry["verifier_accepted"] == (ident not in rejected), (ident, entry)
        if ident not in rejected and ident != "A5":
            assert entry["execution"]["matches_source_oracle"], (ident, entry)
    error = by_id["A5"]["execution"].get("execution_error", "")
    if mode == "baseline":
        assert error == "AssertionError: array freed with occupied slot", error
    else:
        assert error.startswith("AdmissionError:") and "arena" in error.lower(), error
    samples = report["phase_b_valid_samples"]
    assert len(samples) == 2 and [len(x["probes"]) for x in samples] == [6, 3]
    for sample in samples:
        assert sample["verifier_accepted"], sample
        for probe in sample["probes"]:
            assert probe["matches_source_oracle"], probe
    return {"mutation_cases": 10, "expected_rejections": len(rejected),
            "internally_accepted_artifacts": 10-len(rejected),
            "valid_new_modules": 2, "valid_new_module_native_probes": 9,
            "classification_assertions": "passed"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-root", type=Path, required=True)
    parser.add_argument("--mode", choices=("baseline", "fixed"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    target, output = args.target_root.resolve(), args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    assert sha(SCRIPT.read_bytes()) == SCRIPT_SHA256, "Gemini contribution changed"
    before = inputs(target)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run([sys.executable, "-c", BOOTSTRAP, str(SCRIPT), str(target)],
                          cwd=target, env=env, capture_output=True)
    raw_path = output.with_name(output.stem + ".raw.json")
    stderr_path = output.with_name(output.stem + ".stderr.txt")
    raw_path.write_bytes(proc.stdout)
    stderr_path.write_bytes(proc.stderr)
    if proc.returncode:
        raise RuntimeError(f"Gemini script exit {proc.returncode}: {proc.stderr.decode()}")
    raw = json.loads(proc.stdout)
    counts = assertions(raw, args.mode)
    supp = subprocess.run([sys.executable, "-c", SUPPLEMENT, str(SCRIPT), str(target), args.mode],
                          cwd=target, env=env, capture_output=True)
    supplement_path = output.with_name(output.stem + ".supplement.json")
    supplement_path.write_bytes(supp.stdout)
    if supp.returncode:
        raise RuntimeError(f"Supplement exit {supp.returncode}: {supp.stderr.decode()}")
    supplement = json.loads(supp.stdout)
    assert inputs(target) == before, "target inputs changed during reproduction"
    result = {"mode": args.mode, "status": "passed", "python": platform.python_version(),
              "target_root": str(target), "script_sha256": SCRIPT_SHA256,
              "runner_sha256": sha(Path(__file__).read_bytes()), "inputs": before,
              "raw_stdout": raw_path.name, "raw_stdout_sha256": sha(proc.stdout),
              "stderr": stderr_path.name, "script_exit": proc.returncode,
              "supplement": supplement_path.name, "supplement_sha256": sha(supp.stdout),
              "supplement_exit": supp.returncode,
              "supplemental_new_contract_native_probes": len(supplement["changed_N4_image_under_N4_contract"]),
              "results": counts,
              "notes": ["Original UNEXECUTED header is retained verbatim; this separate report records local execution.",
                        "A5's supplied old N8 arena is not admissible for its coordinated N4 artifact.",
                        "B1 offset 40 is 8-byte aligned despite the original probe name; B2 offset 231 tests an unaligned read.",
                        "No general soundness, source preservation, hardware or performance claim follows."]}
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"mode": args.mode, "status": "passed", **counts,
                      "supplemental_new_contract_native_probes": 4,
                      "raw_stdout_sha256": result["raw_stdout_sha256"]}, indent=2))


if __name__ == "__main__":
    main()
