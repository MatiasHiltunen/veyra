# Executable scalar emitter experiment

`emitter.py` writes real AArch64 instruction words and an ELF64 container using
Python's standard library. The source interface is intentionally much smaller
than VEYRA. `FORMAT.md` fixes its grammar, internal ABI, instruction recipes,
relative table representation, container layout and untrusted metadata schema.

The experiment is executable: its output can be decoded and run by the separately
implemented instruction model. **The ELF is not a Linux-startable program.** Its
entry requires a caller to establish the trusted x28 floor, mapped stack, aligned
SP, arguments and a return address. No OS entry adapter, syscall or process exit
is supplied. AArch64 hardware, QEMU, randomized actual loading and a formal
preservation proof are separate gates; success in the model does not complete them.

## Use

From this directory:

```sh
python emitter.py examples/rel32_call.vsp --elf example.elf --manifest example.manifest.json
```

Or use the API:

```python
from emitter import compile_source

artifact = compile_source(source_text)
elf_bytes = artifact.elf
untrusted_certificate = artifact.manifest
instrumentation = artifact.stats
```

The default is manifest 2 with compact, typed fixup records. Passing
`manifest_version=1` (or CLI `--manifest-version 1`) preserves historical
manifest output. Both versions generate identical ELF bytes and instrumentation.
The checker supports both through separately implemented validation paths.

Invalid or unsupported source raises `CompileError`; it does not fall back to an
assembler, add a helper, silently grow a register bank, or change an entry recipe.
The compiler itself makes no subprocess calls. The command-line driver only
reads/writes files and prints statistics.

## What executes

Each function selects bank0, bank4 or bank8, cleanup headroom K and a finite ceiling
B before its body. The compiler immediately commits the fixed prologue with
reserved F/E fields. While it reads body lines, it assigns carry registers and
local stack extents, checks each operation, and appends its native instruction
sequence. At `end`, it rounds the final frame extent, checks E=F+K and call bounds,
and resolves the reserved fields and local branches. Global finalization patches
declared calls and relative references and writes ELF headers/segments. Neither
closure nor finalization reads the source body or replays its operations.
Manifest-2 finalization then packs the already resolved fixup records into a
sorted symbol pool and six-field rows. This is a metadata serialization step;
the internal patch representation is unchanged. The versioned schema fixes
repeated mask/domain/coordinate properties, while every variable target, pair,
value and site remains explicit for independent checking.

All carries are u64. Checked addition emits ADDS followed immediately by B.CS;
overflow returns `(x0,x1)=(0,1)` through the common epilogue. Normal return has
`x1=0`. Entry headroom failure executes a frame-free `BRK #0x51`, which the model
reports as terminal resource abort. It is not a recoverable frame-entry return.

Locals are explicit static byte reservations. Stores and loads address one
8-byte initialized cell at a time; no pointer escapes. Small offsets use
STUR/LDUR. Larger offsets materialize the positive distance below x29 and form the
address in reserved scratch. The largest fixture exercises nonzero high-half F/E
patches and a cell beyond 64 KiB, rather than only testing small immediates.

Direct calls reserve one BL. Constant-index CodeRef calls use exactly
ADRP/ADD/LDRSW/ADD/BLR with separate cell, delta and target registers. Each cell
stores a signed rel32 measured from that cell. Table bounds are static in this
slice; dynamic indices are rejected. Table targets have the same fixed ABI,
effect/context/failure upper bounds, and an independently checked advertised
stack ceiling. Because this layout puts tables before text, its valid rel32 cells
are positive; negative legal cell deltas are not exercised by these fixtures.

The image is ET_DYN with read-only headers/tables in the first page and executable
text starting at RVA4096. It has no dynamic loader, dynamic relocations, mutable
data, writable executable pages or absolute address table. The image writer is
part of the implementation under test, not an external linker.

## Fixtures and source-level checks

| Fixture | Purpose | Final F / E | Expected normal result |
| --- | --- | ---: | --- |
| `checked_add.vsp` | bank0, carry arguments, checked addition | 16 / 16 | a+b |
| `literal.vsp` | all four u64 literal chunks | 16 / 16 | 0x123456789abcdef0 |
| `locals_bank4.vsp` | saved bank, initialized local cell, nonzero K | 80 / 112 | 2a+b |
| `large_frame_bank8.vsp` | high-half F/E patches and large local address | 65680 / 65744 | 2a |
| `direct_call.vsp` | forward direct call and failure propagation | caller48 / 64; callee16 / 16 | a+b |
| `rel32_call.vsp` | two-entry immutable callable table | caller80 / 96; targets16 / 16 | a+b |

Arithmetic is checked in source order; a normal formula in this table presumes
that each intermediate addition fits u64. Generated `.elf`/`.manifest.json` pairs
are under `examples/generated`. `emitter_checks.json` records 26 completed
emitter-side checks: six repeated-build byte/metadata comparisons, 19 invalid
source rejections, and a late local allocation after 1,000 already committed
addition recipes. The latter finalizes F=80 and E=96 without body replay. These
checks do not establish native safety; independent validation and mutation results
are reported separately by the checker/runner.

The historical 26 cases remain reproducible in `emitter_tests.py`, now joined
by four manifest-version/compatibility methods (30 methods total). They compare
legacy output to all six immutable stored fixtures, require exact native bytes,
stats and non-fixup metadata across versions, and check compact obligations and
API/CLI version selection. The suite imports the emitter only and does not read the
independent native checker. From this directory, run:

```sh
python emitter_tests.py --log ../results/emitter_unittest.log --json ../results/emitter_unittest.json
```

The source-rejection methods assert the specific rejection reason. In particular,
the call-ceiling case satisfies its own F+K requirement and fails specifically on
F plus the declared callee ceiling. The late-allocation case additionally checks
the proposed native offsets and resolved F/E field values; those are producer
instrumentation checks, not independent instruction validation.

## Instrumentation and evidence limits

The source iterator has one forward iteration over `StringIO`, yields one tokenized
line, and has no seek/peek/rewind path. It updates line-visit counts, source-byte and
token counts, a source digest, and the maximum current statement size. The emitter
counts committed instruction bytes and typed patch writes. Every resolved patch
is confined to its declared zero-initialized bit mask and may be applied once.
Patch masks cannot overlap. Range, alignment and opcode/register preservation are
checked before writing each field.

The implementation retains interface/layout tables, current carry and initialized
cell maps, native bytes, typed fixups, and proof/debug records. Debug records name
source lines and native recipe operands; they are not read by the emitter after
commitment. They and the per-line visit map consume memory proportional to source
size. The input string itself is supplied in memory. There is **no claim of
constant-memory compilation**, nor does a counter prove the implementation's
single-traversal property by itself. Code review plus the measured counters are
the available evidence for this experiment.

The certificate is attacker-editable. A decoder must validate actual instruction
semantics, control-flow targets, initialized cells, frame/headroom constants,
preserved registers, table cells and load-affecting ELF properties. Certificate
fields, a matching source hash, or repeated deterministic output are not proofs.
A safe alternative implementation or same-contract table target may pass native
safety while violating source correspondence; identity and correctness must be
tested separately.

## Deliberate exclusions

This slice has no loops or general conditionals, no dynamic CodeRef index, no
automatic spills, no credited entry, no ownership/destructor cleanup, no incoming
stack arguments, no shared snapshots, no atomics, no implicit hardware exception
edges, no devices, no kernel entries, no FP, no external ABI adapter, and no
optimization. K is reserved/checkable headroom only: there are no cleanup helper
calls to consume it. Carry pressure beyond the declared bank is rejected. The
16-byte frame minimum and positive-frame call ceiling inequalities exclude
recursive call cycles in this finite-ceiling subset.

The scalar scope is an implementation experiment for parts of RFC §§10–11 and
15.3. It cannot establish the full RFC native-safety or semantic-preservation
claims, ownership safety, OS completeness or performance gates.

## Primary instruction references

The encoder uses the A64 architectural encodings and operand semantics documented
by Arm; the independent checker must derive its decoder separately.

- [Arm A-profile A64 ISA, DDI0602, 2025-06, Base Instructions](https://support.arm.com/documentation/ddi0602/2025-06/Base-Instructions)
- [MOVK, DDI0602 2025-06](https://support.arm.com/documentation/ddi0602/2025-06/Base-Instructions/MOVK--Move-wide-with-keep-?lang=en)
- [MOVZ, Arm Architecture Reference Manual](https://support.arm.com/documentation/ddi0487/md/-Part-C-The-AArch64-Instruction-Set/-Chapter-C6-A64-Base-Instruction-Descriptions/-C6-2-Alphabetical-list-of-A64-base-instructions/-C6-2-285-MOVZ)
- [LDRSW immediate, DDI0596](https://support.arm.com/documentation/ddi0596/2020-12/Base-Instructions/LDRSW--immediate---Load-Register-Signed-Word--immediate--?lang=en)
- [ADRP, Arm Compiler armasm User Guide](https://support.arm.com/documentation/dui0801/l/A64-General-Instructions/ADRP--A64-?lang=en)
