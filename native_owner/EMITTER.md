# Native ownership emitter integration

`emitter.py` implements the closed source language and native recipes in
`CONTRACT.md`. It writes actual AArch64 instructions and ELF64 bytes directly
using Python's standard library. The previous scalar project is unchanged; this
implementation does not import it, an assembler, the native checker, or a backend.

This is an **internal-ABI fixture with an externally established typed arena**.
It is not a Linux-startable executable, general allocator, arbitrary ownership
language, OS image, or proof that arbitrary incoming arena bytes are valid.

## Compile and reproduce the source tests

From this directory:

```sh
python emitter.py examples/n4_k64.vow --elf example.elf --manifest example.manifest.json
python emitter_tests.py --log results/emitter_unittest.log --json results/emitter_unittest.json
```

The API is `compile_source(text) -> Artifact(elf, manifest, stats)`.
Invalid or unsupported source raises `CompileError`. The manifest and statistics
are untrusted output proposals; the separate native checker must inspect the
resolved image independently.

The front end accepts one declared `main`, exactly the fourteen ordered source
operations, and a final `end`. Missing, repeated or reordered operations are
rejected. User-supplied helper bodies, arbitrary owner creation, early returns,
reads/reloads after `end_view`, and cleanup bypasses are outside this grammar.
The only source variations are the admitted N/K parameters, finite ceiling B,
and the U16 literal used to overwrite the old physical offset register.
This narrow source grammar is an intentional boundary of this gate.

## What the emitted module does

Main receives an arena base, arbitrary u64 slot index, and arbitrary u64 byte
offset. It guards the slot index before deriving the cell address, checks the tag,
loads payload bits, then clears the tag to transfer ownership. It opens a read
view, guards the eight-byte access, and spills both the view pieces and interior
pointer. A real helper overwrites x0–x17. Main reloads the three homes and performs
the read through the previously captured pointer, despite reusing x24 for another
scalar. The original source offset is not reread from its old physical register.

The explicit `end_view` emits a NOP marker whose weakening obligation belongs to
the native proof rules. The NOP itself does not create or revoke hardware memory
permissions. Put returns the extracted owner to the exact selected cell before
the common dynamic cleanup loop retires every Full buffer and then the array.
Index and Empty failures enter cleanup with the original folded Slots; offset
failure first retires the extracted owner, then enters the common loop. Return
provides value/status and the count of retired buffer owners.

The `release` helper performs concrete provider writes: it clears the associated
live flag and increments its initially zero release count. This is logical
provider retirement; it does not unmap memory. Array retirement is performed
only after the cleanup loop's all-empty condition. Whether the decoded program
establishes those resource rules is checked independently; the emitter's names
and operation records are not sufficient evidence.

## Frame, code and fixups

Every main selects bank8 and guarded entry. It discovers its three 8-byte homes
when it encounters `spill_view` and `spill_ptr`: FP-72, FP-80 and FP-88. Closure
computes F=112 and E=128, using the separate declared cleanup credit of16. Here
the source's `bytes K` parameter is the buffer extent, not the cleanup credit.
Both helpers are credited(16) and have real 16-byte FP/LR frames with no entry
guard. The main header requires a ceiling covering F+16, at least128.

The prologue commits separate zero-filled F/E MOVZ/MOVK fields before processing
the body. Each operation appends its hot native recipe at encounter. Closure
emits the fixed epilogue and closed cold-failure templates, computes the frame,
and resolves size/local-branch fields. Finalization emits the two fixed helper
bodies, resolves their BL fields, and writes the ELF container. It does not
inspect source statements or replay the operation/debug stream.

| Function | RVA extent | Bytes | Instructions |
| --- | --- | ---: | ---: |
| main | 4096–4496 | 400 | 100 |
| clobber | 4496–4588 | 92 | 23 |
| release | 4588–4632 | 44 | 11 |

Each image contains 536 bytes of native text and is 4,632 bytes long. ELF is the
closed two-segment ET_DYN representation: R headers at RVA0, RX text at RVA4096,
no writable image segment, no relative tables and no dynamic relocations.

There are twenty fixed-width fixups: four F/E fields, seven conditional branches,
five unconditional branches, and four direct calls. Every record gives the field
mask, source coordinate, target symbol, signedness, scaling and range. F/E pair
identities are `main:F` and `main:E`; branch symbols are `main:LABEL`, and calls
target `function:clobber` or `function:release`. A patch may fill its reserved
field once and cannot change committed opcode/register bits or overlap another
field. The emitted manifest exposes every relevant label and instruction offset
for independent validation and mutation experiments.

## Typed entry and platform assumptions

The caller supplies the arena representation from `CONTRACT.md`: every Full
slot uniquely owns one fully initialized live buffer; all such owners are
accounted for; inactive fields grant no authority. Array cells, provider headers,
buffers, image and stack have the required disjoint extents. Address arithmetic
does not wrap. The arena is resident Normal RAM with no concurrent observer or
mutation. Invalid initial arenas are outside this typed entry precondition;
main does not dynamically reconstruct ownership from arbitrary bytes.

The platform permits unaligned ordinary scalar Normal-memory loads, with
alignment checking disabled for this access. O is a byte offset, including
unaligned values; the emitter does not silently impose eight-byte alignment.
Stack access still follows the selected SP alignment. Unexpected synchronous or
asynchronous faults are outside this first execution contract. Boot, device and
exception profiles cannot inherit these assumptions without admission.

The caller establishes aligned SP, trusted x28, mapped stack and return state.
An initial stack admission failure executes frame-free `BRK #0x51` before any
frame or arena write, retaining the incoming resources. Accepted ordinary and
recoverable return paths retire all initial Full buffers and the array.

## Fixtures and completed emitter tests

Twelve `.vow` sources and their frozen `.elf`/`.manifest.json` pairs are under
`examples/` and `examples/generated/`. `examples/fixtures.json` records their
parameters, filenames and hashes. The overwrite variants are:

| N | K=16 | K=64 | K=256 |
| ---: | ---: | ---: | ---: |
| 1 | 0 | 1 | 7 |
| 2 | 8 | 15 | 16 |
| 4 | 63 | 64 | 255 |
| 8 | 256 | 4095 | 65535 |

`emitter_tests.py` has 108 passing unittest methods: twelve frozen/deterministic
fixtures, fourteen missing-operation cases, fourteen duplicate-operation cases,
thirteen adjacent reorderings, twenty-two malformed-header cases, twenty-two
syntax/lifecycle misuse cases, five contract/formatting tests, and six input-budget
and counter regression tests. One contract
method checks all128 admitted N/K header combinations; another checks overwrite
and finite-ceiling boundaries. These nested parameter checks are not counted as
additional unittest methods. Raw output and structured results are saved in
`results/emitter_unittest.log` and `results/emitter_unittest.json`.

The tests import the emitter only. They check source rejection, deterministic
bytes, frozen artifact agreement, and reported instrumentation. They do not prove
native ownership, cleanup induction, instruction semantics or source preservation.
The independent checker and external execution/shadow oracle provide their own
separately reported evidence.

## Instrumentation limits

The source iterator increments its actual forward-iteration count, line visits,
byte and token counts while hashing encountered input. Line visits use addition,
so a test-injected rewind is visible rather than overwriting the old count with1.
Production compilation has no seek, peek or rewind path. The current operation
emits directly with a one-operation selection
window. The emitter retains declarations, native bytes, fixups, the three-home
map and PC/debug records; it has no source-body AST or optimizer pass.

The input string, per-line visit map and debug stream still consume memory. The
counters are untrusted implementation instrumentation, not a proof of single
traversal or a constant-memory claim. Helper generation and native finalization
are separately visible work, even though neither rereads source. Timing from
unittest output is test-run timing and is not a compiler performance gate.

Seven zero-valued fields listed in `DECLARED_ZERO_FIELDS` describe the current
closed implementation: seeks, body replays, finalizer source reads, retained AST
nodes, retained body text, optimizer passes and external subprocess invocations.
They are declarations, not live hooks capable of detecting future code changes.
Source inspection and separate execution tests remain necessary to substantiate
the architecture. No verifier trusts these fields.

The forward iterator now limits the complete input to 1,048,576 UTF-8 bytes,
16,384 physical LF-delimited lines, and 16,384 characters per physical line
(including a newline when present). Comments and blank lines before or after the
program count. The independent source oracle implements the same public limits
without importing the emitter. These limits reject excess work at the API boundary;
they do not prevent the caller from allocating a large input string first.
