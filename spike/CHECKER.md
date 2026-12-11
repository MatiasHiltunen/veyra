# Independent final-byte checker and execution model

## What this experiment establishes

`checker.py` independently decodes the final little-endian AArch64 instruction
words in a complete ELF image. It does not import the source parser, emitter or
their encoding tables. The shared `FORMAT.md` specifies the admitted internal ABI
and closed recipes. The verifier derives each recipe from final bytes and checks
its operands, successors and state transitions. `operations` and `stats` are debug
claims and are not accepted as safety evidence.

The accepted subset is deliberately small: guarded fixed frames, banks 0/4/8,
initialized 64-bit local cells, literal/argument carries, checked unsigned addition,
finite direct calls, and statically indexed noncapturing relative callable tables.
Heap operations, dynamic indexing, arbitrary control flow, credited entry,
privileged operations, interrupts, external ABIs and general source-to-native
preservation are outside this checker.

The executable checks and tests are evidence for this subset. They are **not a
machine-checked safety theorem, a complete AArch64 implementation, or a compiler
correctness proof**. In particular, accepting a changed safe literal is intended:
the result may differ from the source even though the native safety conditions
continue to hold. A differential source/execution check has a separate job.

## Public interface

```python
verify_image(elf: bytes, manifest: dict) -> dict
run_image(elf: bytes, manifest: dict, args=(0, 0), stack_extent=1048576,
          *, load_bias=0, step_limit=1000000) -> dict
decode_word(word: int, pc: int = 0) -> Instruction
decode_bytes(data: bytes, base: int = 0) -> list[Instruction]
```

Verification returns `accepted` and `reasons`. Accepted results also contain the
rederived function/frame summaries, instruction/call counts, coverage and explicit
limitations. Rejections are structured and do not depend on a hash check.

Execution first verifies the exact supplied image. `status` is `ok`, `overflow`,
`stack_abort`, `rejected` or `execution_error`. Normal and overflow returns include
`result` and the actual x1 `failure_code`. Traces report calls, taken conditional
branches and terminal/return events; `recent_pcs` contains the last 64 instruction
PCs. `stack_writes` counts actual 8-byte write operations, including the two parts
of STP. It is zero when an outer entry guard fails.

`run_image` steps decoded instructions, models 64-bit arithmetic and NZCV, uses
sparse initialized stack memory, sign-extends LDRSW, and follows the actual BL,
BLR and RET addresses. It checks stack bounds and restored continuations while
executing. It accepts a common page-aligned load bias in a deliberately bounded
lower address range. The synthetic image and stack must not overlap. This models
the arithmetic/mapping assumptions; it is not an operating-system ELF loader.

The checker and this interpreter **share the independent decoder**. They are
separate safety and execution implementations but are not independent decoding
oracles. Capstone/Unicorn checks in the integration harness are additional evidence
and must be reported separately from this stdlib-only checker.

## Native obligations checked

| Obligation | Evidence from final bytes |
|---|---|
| Complete load-affecting ELF container | ELF64/little-endian/ET_DYN/AArch64 header dimensions; exactly two admitted PT_LOAD segments; exact header/R/RX layout; no sections, relocations, interpreter, dynamic features, writable regions, nonzero gaps or trailing data |
| Mapping separation | File extents, page alignment, page-rounded virtual overlap, physical layout and file-byte aliases; fixed entry at the first admitted routine |
| F and E separation | Two independent materializations; F derived from bank saves plus disjoint local extents; `E=F+K`, ranges and 16-byte alignment; only F enters the allocation recipe |
| Guard before store | Actual incoming SP copy, subtraction against x28, unsigned borrow edge, extent comparison and second unsigned edge; both reach the frame-free `BRK #0x51` landing |
| Saved caller state | Incoming x29/x30 stored before FP changes; fixed bank slots; exact restoration of SP, FP, LR and bank; no admitted ordinary write to x28 |
| Initialized local access | Each actual address is a declared 8-byte local cell disjoint from saves and covered by F; every load is preceded by an actual store on its surviving path |
| Checked addition | ADDS on initialized carries immediately followed by the unsigned-carry failure branch; failure returns x0=0/x1=1 through the shared epilogue |
| Native call contracts | Exact direct target entry or validated callable constructor; bank0 has no calls; caller argument initialization; actual x1 failure test and propagation; all bodies satisfy the same return contract |
| Finite stack ceilings | Every entry covers E, every direct call satisfies `F+B_target<=B_caller`, and every indirect call covers the table ceiling. Positive F makes a recursive cycle unable to satisfy all these inequalities. |
| Static rel32 cells | Every cell is read from the immutable segment; signed displacement plus that exact cell RVA equals a checked routine entry; all target ceilings fit the advertised table ceiling |
| Relative callable constructor | Adjacent ADRP/ADD cell address, LDRSW into x16, ADD from the same x15 anchor into distinct x17, BLR x17, and no admitted incoming edge into the sequence |
| Typed patches | Complete final patch-site coverage; exact masks, signedness, scale, representable ranges, final values, coordinates, target identities and producer/consumer pairs |

Function and block boundaries in the manifest are proposals. The function list
must partition all executable bytes into complete recognized routines, and each
boundary must coincide with the independently derived prologue/body/failure/return
layout. There are no permitted branches other than the recognized guard, overflow,
call-failure and return edges. Consequently no certificate-only block fact can
create an unchecked entry into a protection sequence.

Patch checking establishes the final values and allowed sites. It does not prove
the emitter's historical promise that a committed opcode was never rewritten.
That promise belongs to emission instrumentation and, eventually, a construction
proof. Likewise, an attacker-editable manifest is not an authenticity root.

The checker accepts historical manifest 1 and compact manifest 2. Version 2
interns target/pair names and stores six-field records; its fixed kind table
supplies masks, domains, sections and coordinate rules. Every variable field is
checked directly against the same independently decoded native-site map, with
strict integer types, sorted/unique sites, exact coverage and no unused symbols.
It additionally compares the masked final word with the admitted field value.
No emitter packer or shared encoding table is imported, and no expanded verbose
proposal list is needed. See [FORMAT.md](FORMAT.md) for the frozen schema.

The two representations have identical derived verdicts for corresponding
canonical artifacts. Version 2 deliberately rejects noncanonical spellings
such as reordered records; legacy acceptance remains on the version-1 path.
Neither representation establishes source preservation or artifact authenticity.

## Why the guarded frame transition is sufficient for this fragment

Let incoming stack pointer be S and the established floor be L. The first
subtraction with flags followed by B.LO rejects `S<L`. On its surviving edge,
the exact unsigned difference is `D=S-L`, without wraparound. The second compare
and B.LO establish `D>=E`. The independently checked constants satisfy
`E=F+K`, with F and K bounded multiples of 16.

The native sequence first saves incoming FP/LR at `S-16`, sets FP to that address,
then computes `FP-(F-16)=S-F` and copies it into SP. Therefore `SP-L>=K`, while the
allocated ordinary frame is exactly F bytes. Fixed bank saves and each admitted
local cell are checked inside this F extent. Credit K cannot enlarge the frame's
memory authority. The return sequence restores bank slots, copies FP to SP, loads
the saved FP/LR and advances SP by 16, recovering S.

Each body has a linear surviving path. Add overflow and callee failure leave that
path for the checked epilogue; they do not merge back before later local loads.
Thus a store encountered before a load establishes initialization on every
surviving incoming path in this fragment. This argument does not generalize to
arbitrary loops or joins, which are rejected.

The reasoning assumes a trusted incoming floor, valid admitted stack mapping,
16-byte incoming SP alignment, initialized argument/FP/LR/bank registers, the
declared A64 scalar semantics and the absence of an external writer changing
validated executable/read-only bytes. The fixture entry is an internal ABI,
**not** an ordinary Linux process entry or a boot/exception adapter.

## Independent opcode fixtures and primary references

`checker_tests.py` has 31 literal instruction/operand fixtures. They are
hand-derived from Arm's published field diagrams, not generated by the emitter
and decoded back. For example, `0xEB1C0210` is SUBS X16,X16,X28: the destination,
base and right operand fields are 16,16,28, with 64-bit shifted-register
subtraction, flag setting and zero LSL shift. `0xA9BF7BFD` specifies STP X29,X30
with SP pre-indexed by -16. `0xF0FFFFEF` is ADRP X15 with page displacement -4096.

The primary Arm sources consulted are revision-specific documents. The decoder
supports only the stable scalar field forms named here; it does not claim support
for all features described in those releases.

- [Arm A64 ISA, 2025-03 release PDF](https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85): MOVK (PDF page652/printed649), LDRSW immediate (page539/printed536), STP (page911), STUR (page978/printed975), and corresponding scalar instruction entries.
- [Arm A64 ISA, 2025-09 release PDF](https://documentation-service.arm.com/static/68da52dfbd7cab51328c0622): ADRP (PDF page35/printed31), B.cond (page59/printed55), BLR (page69), and associated scalar forms.
- [Arm 2025-09 data-processing register encoding index](https://support.arm.com/documentation/ddi0602/2025-09/Index-by-Encoding/Data-Processing----Register): the separate shifted and extended ADD/SUB classes, flag bit and register fields.
- [Arm MOV to/from SP, 2025-03](https://support.arm.com/documentation/ddi0602/2025-03/Base-Instructions/MOV--to-from-SP---Move-register-value-to-or-from-SP--an-alias-of-ADD--immediate--): SP-copy semantics through ADD immediate.
- [System V gABI program loading](https://gabi.xinuos.com/elf/08-pheader.html): ELF64 program-header field meanings, PT_LOAD file/memory extents, alignment and zero-fill behavior. This experiment imposes a stricter fixed layout and rejects zero-fill/BSS.

The tests also reject representative unsupported/privileged words. Literal
fixtures cover only a small sample of operands and do not prove the masks correct.
The integration harness should compare every emitted word with an external
decoder and independently execute generated programs, including mutations.

## Running the local checks

```sh
python checker_tests.py
python checker.py examples/generated/checked_add.elf \
  examples/generated/checked_add.manifest.json --run --arg0 12 --arg1 30
```

The checker-specific suite currently contains 14 unittest methods: the literal
ISA fixtures; unadmitted words; all six complete examples; arithmetic overflow;
frame-free stack failure; distinct F/E admission; common-bias relative calls;
guard mutation; frame/headroom certificate mutation; rel32 instruction-interior
mutation; wrong-anchor constructor mutation; uninitialized-local mutation; ELF mutations; and a safe literal
change that deliberately demonstrates the safety/preservation distinction.
