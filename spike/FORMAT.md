# Scalar streaming spike: source version 1, manifest versions 1 and 2

This contract is shared by separately implemented emitter and checker. The checker
must not import or read the emitter encoder. This is a tiny experimental language,
not the VEYRA compiler. Its ELF is an internal-ABI fixture, **not a Linux program**.

## Source (one statement per line, `#` starts a comment)

```
veyra-spike 1
declare NAME bank0|bank4|bank8 cleanup_credit K ceiling B
declare NAME bank0 cleanup_credit K ceiling B entry leaf16-v1
... all declarations before bodies ...
table NAME ceiling B = TARGET TARGET ...
fn NAME
carry NAME arg0|arg1|UNSIGNED_INTEGER
local NAME BYTE_COUNT
store LOCAL BYTE_OFFSET CARRY
load CARRY LOCAL BYTE_OFFSET
add DEST_CARRY LEFT_CARRY RIGHT_CARRY
call DEST_CARRY FUNCTION LEFT_CARRY RIGHT_CARRY
callref DEST_CARRY TABLE CONSTANT_INDEX LEFT_CARRY RIGHT_CARRY
return CARRY
end
```

Identifiers are ASCII `[A-Za-z_][A-Za-z0-9_]*`. Unsigned integers are decimal or
`0x` hexadecimal. Exactly one terminal `return` ends each body; no later statement
except `end`. Declarations and tables precede bodies. Each declaration has exactly
one body. At least one function exists. ELF entry is the first declared function.
All functions take two arbitrary u64 values in x0/x1. Normal return is x0=result,
x1=0; checked unsigned addition overflow returns x0=0,x1=1. Entry stack failure
is terminal BRK #0x51 (not an ordinary failure return). All functions are guarded,
no effects except local stack access, no captures, no FP, no external calls.
Incoming SP is 16-byte aligned; trusted x28 is the floor; x29/x30 are initialized;
the caller admits its stack mapping. Return preserves SP,x28,x29,x30 and the
selected fixed preserved bank. x15–x17 are scratch. All carries are initialized
when declared and assigned in encounter order to bank0=x9–x14,
bank4=x19–x22, bank8=x19–x26. Bank0 prohibits calls. Carry names cannot shadow.
Calls preserve carries through the selected bank; call result replaces DEST.
`arg0`/`arg1` carry declarations must precede any call or operation that overwrites
x0/x1. Literal carry initialization uses exactly MOVZ plus three MOVKs (four
16-bit chunks). Source adds use ADDS followed immediately by B.CS overflow.

Local byte counts and offsets are multiples of 8. Locals reserve uninitialized
storage; store initializes one 8-byte cell and load requires that cell initialized.
No local aliasing, escaping pointers, references or variable indices are admitted.
The first local starts just below the fixed saved bank; its cell zero is at
`x29 - (bank_bytes + 8)`, its cell one 8 bytes lower, etc. Total frame
`F = align16(16 + bank_bytes + sum(local sizes))`, `16 <= F <= 1048576`.
K is multiple16, 0..1048576; `E=F+K<=2097152`. Declared ceiling B is multiple16,
E<=B<=16777216, and for every call F+callee/table ceiling<=B. Tables' advertised
ceilings cover every target's declared ceiling. Recursion consequently cannot
satisfy these positive-frame obligations. No credited entries or cleanup helpers.

### Explicit fixed leaf entry (`leaf16-v1`)

The optional declaration suffix `entry leaf16-v1` selects a closed, versioned
native recipe before any body statement. It requires `bank0` and permits only
`carry`, `add`, and terminal `return`. Any `local`, `store`, `load`, `call`, or
`callref` rejects the source; a later body cannot silently change its entry
recipe. The frame remains **F=16**, including the saved incoming FP/LR. K and B
retain the ranges, alignment, cleanup-headroom and ceiling meanings above.
E=16+K is known at declaration time and must fit B. The entry guard and failure
contract are identical to ordinary guarded entries.

This changes only entry construction. It does not create a frameless ABI,
credited entry, new callee preservation rule, or ability to spend K as local
storage. Ordinary bank4/bank8 callers and checked CodeRef tables may target a
leaf16 function using its existing guarded contract and declared ceiling.
Return/overflow/stack-abort sequences below remain unchanged.

Absent the suffix, the original recipe, emitted bytes, manifest fields and
typed fixups stay unchanged, including bank0 functions without locals. Native
recipe version `leaf16-v1` is separate from fixup serialization versions 1/2.

## Exact native templates

All instructions are little endian A64. Coordinates below are text offsets/RVAs,
never assembly line numbers. Opcode bytes are independently implemented.

Every ordinary prologue has this order (all arithmetic 64-bit):

```
MOVZ x15, E[15:0]
MOVK x15, E[31:16], LSL #16
ADD x16, SP, #0
SUBS x16, x16, x28
B.LO stack_abort
SUBS xzr, x16, x15
B.LO stack_abort
MOVZ x15, F[15:0]
MOVK x15, F[31:16], LSL #16
SUB x15, x15, #16
STP x29, x30, [SP, #-16]!
ADD x29, SP, #0
SUB x16, x29, x15
ADD SP, x16, #0
STUR x19, [x29, #-8]      ; bank4/bank8 only
STUR x20, [x29, #-16]     ; etc, ascending registers
...
```

An explicitly selected `leaf16-v1` prologue is instead:

```
MOVZ x15, E[15:0]
MOVK x15, E[31:16], LSL #16 ; exactly when E >= 65536
ADD x16, SP, #0
SUBS x16, x16, x28
B.LO stack_abort
SUBS xzr, x16, x15
B.LO stack_abort
STP x29, x30, [SP, #-16]!
ADD x29, SP, #0
```

The canonical form has eight instructions when E<65536 and nine otherwise;
there is no zero high-half MOVK in the short form. E's immediate fields are
committed directly from the header and are **not fixups**. F is established by
the exact 16-byte STP allocation, with no F materialization or further SP
subtraction. The native checker independently decodes E, validates E=16+K<=B,
checks both failure branches before the first store, and proves no local or
call authority exists in the body. `entry_recipe` must be the exact string
`leaf16-v1` when present; null, alternate names and extra F/E fixups reject.
The usual branch/call/table fixup checks continue to cover their actual sites.

For `store/load` use STUR/LDUR Rt,[x29,#negative_offset] when offset fits signed
imm9. Otherwise use MOVZ x15,offset[15:0]; MOVK x15,offset[31:16],LSL#16;
SUB x16,x29,x15; STR/LDR Rt,[x16,#0]. The positive offset is fixed at source
encounter, never patched. Store/load registers are assigned carry registers.
MOV register is ORR Xd,XZR,Xm. Add is ADDS carry,carry,carry; B.CS overflow.

Direct call: MOV x0,left; MOV x1,right; BL target; SUBS xzr,x1,#0;
B.NE epilogue; MOV destination,x0.

Constant-index table call: same two argument moves; ADRP x15,cell;
ADD x15,x15,#cell_low12; LDRSW x16,[x15,#0]; ADD x17,x15,x16;
BLR x17; SUBS xzr,x1,#0; B.NE epilogue; MOV destination,x0.
The bounds proof is the declared constant index and independently validated table
extent. Dynamic CodeRef indexing is outside this spike. x15 (cell anchor), x16
(signed delta), x17 (target) are distinct. No independent entry inside the recipe.

Return: MOV x0,carry; MOVZ x1,#0; B epilogue. Then (always emitted) overflow:
MOVZ x0,#0; MOVZ x1,#1; B epilogue. Then epilogue: LDUR each fixed bank register
from its saved slot, ADD SP,x29,#0; LDP x29,x30,[SP],#16; RET x30.
Then stack_abort: BRK #0x51. No instructions follow within this function.

## ELF64 layout

ELF64 little endian, ET_DYN=3, EM_AARCH64=183, ELF version 1; ELF header 64 bytes,
program headers at byte64, each56 bytes, exactly two PT_LOAD segments. No section
table, interpreter, dynamic segment, dynamic relocations, or writable segment.
Header+program headers occupy read-only non-executable bytes in segment0:

* segment0: type LOAD, flags PF_R=4, offset/vaddr/paddr 0, align4096;
  filesz=memsz=`ro_size`, ending after the relative table cells, with `ro_size>=176`.
* segment1: type LOAD, flags PF_R|PF_X=5, offset/vaddr/paddr4096, align4096;
  filesz=memsz=`text_size` (no trailing bytes beyond the text).

All relative tables are concatenated at RVA176 (4-byte aligned), in declaration
order; each cell is signed little-endian rel32 = target_entry_RVA - cell_RVA.
Table storage must end at or before RVA4096. Bytes after ro_size through4095 are
zero padding outside the segment file extent. Text starts at RVA4096. Functions
are consecutive in declaration/body order (body order must match declarations).
Entry is first function RVA. Text <=64MiB, each function<=512KiB.
e_flags=0, e_shoff=0, e_shentsize=e_shnum=e_shstrndx=0; no ignored load features.
Page-aligned common load bias preserves relative calls and table addressing.

## Python API and untrusted manifest

`compile_source(text: str, *, manifest_version: int = 2) -> Artifact` with
`.elf: bytes`, `.manifest: dict`, `.stats: dict`. Version 2 is the default;
`manifest_version=1` retains the historical verbose manifest. Only the exact
integers 1 and 2 are accepted. The two serialization choices emit identical
native bytes for the same source, including the selected entry recipe.
The CLI accepts `--manifest-version 1|2` with the same default.

Manifest JSON has `format="veyra-scalar-spike-1"` or
`format="veyra-scalar-spike-2"`, `entry`,
`text_rva=4096`, `text_size`, `ro_size`, `functions`, `tables`, `fixups`, `stats`.
Functions are a list, each:
`{name,start,end,body_start,overflow,epilogue,stack_abort,bank,K,B,F,E,locals,carries,calls,operations}`.
Only explicitly selected leaf16 functions add `entry_recipe="leaf16-v1"`.
The checker validates that selector against the complete native recipe; it
cannot grant authority to arbitrary bytes by itself. Legacy functions omit it.
All native locations in these records are RVAs. `locals` lists
`{name,size,first_offset}` positive offsets below x29; `carries` maps names to
register numbers. Calls list `{kind,pc,target}` or `{kind,pc,table,index}`.
Operations list `{op,pc,end,...}` as untrusted recipe boundary/debug proposals;
checker must decode bytes, establish state, and validate claimed operands.
Tables list `{name,start,count,B,targets,cells}`; cells are RVAs.
Every metadata fact is attacker-editable; this is neither authenticity nor a
complete semantic-preservation certificate.

Version 1 typed fixups list `{kind,section,offset,site_rva,target,target_rva,mask,signed,
scale,min,max,pair,value}`. `offset` is text-relative or ro-relative (ro origin0).
Kinds: `frame_F_lo16`, `frame_F_hi16`, `headroom_E_lo16`, `headroom_E_hi16`,
`branch_cond19`, `branch26`, `call26`, `adrp21`, `add_lo12`, `rel32`.
F/E holes use mask0x001fffe0; branch19 mask0x00ffffe0; branch26 mask0x03ffffff;
ADRP mask0x60ffffe0; ADD low12 mask0x003ffc00; rel32 mask0xffffffff.
Branch values are byte displacements, scale4, signed; ADRP value is page delta,
scale4096, signed. F/E chunks are unsigned, scale1; paired identity groups
both fields. add_lo12 is unsigned0..4095. rel32 is signed byte displacement.
Masks may never overlap and opcode/register bits cannot change after commitment.

### Manifest 2 compact fixups

Only the manifest format and the representation of `fixups` change. Manifest 2
uses exactly this object (no extra keys):

```text
{
  "format": "veyra-scalar-fixups-2",
  "symbols": [sorted, unique, nonempty strings],
  "records": [[site_rva, kind_id, target_symbol, target_rva, pair_symbol, value], ...]
}
```

`target_symbol` and non-null `pair_symbol` are zero-based indices into `symbols`.
Every symbol must be referenced; the pool cannot contain unused entries. Records
must be lists of exactly six fields, strictly increasing by `site_rva`, with
complete coverage of the independently reconstructed patch sites. Integers must
have exact integer type: booleans, floating-point values and numeric strings
are rejected. `target_rva` is null only for frame/headroom chunks. `pair_symbol`
is null only for branches, direct calls and rel32 cells. Other numeric fields
cannot be null. The checker compares target identities, values and pairing
identities to facts independently derived from the exact native image.

The following kind table is closed and versioned. Masks, signedness, scale,
range and section are constants of the kind, not candidate-supplied overrides.
Offsets are `site_rva - 4096` in text or `site_rva` in the read-only segment.

| ID | Kind | Mask | Signed | Scale | Inclusive value range | Section |
| ---: | --- | --- | --- | ---: | --- | --- |
| 0 | frame_F_lo16 | 0x001fffe0 | no | 1 | 0..65535 | text |
| 1 | frame_F_hi16 | 0x001fffe0 | no | 1 | 0..65535 | text |
| 2 | headroom_E_lo16 | 0x001fffe0 | no | 1 | 0..65535 | text |
| 3 | headroom_E_hi16 | 0x001fffe0 | no | 1 | 0..65535 | text |
| 4 | branch_cond19 | 0x00ffffe0 | yes | 4 | -2^20..2^20-4 | text |
| 5 | branch26 | 0x03ffffff | yes | 4 | -2^27..2^27-4 | text |
| 6 | call26 | 0x03ffffff | yes | 4 | -2^27..2^27-4 | text |
| 7 | adrp21 | 0x60ffffe0 | yes | 4096 | -2^32..2^32-4096 | text |
| 8 | add_lo12 | 0x003ffc00 | no | 1 | 0..4095 | text |
| 9 | rel32 | 0xffffffff | yes | 1 | -2^31..2^31-1 | ro |

The checker validates compact records directly against its decoded site map,
without rebuilding verbose dictionaries or importing the emitter's packer.
It also checks each encoded field under the fixed mask against the final word.
The ELF load map and decoded instruction/table partitions still establish all
extent, permission, alignment and same-cell address obligations. A complete
image check remains mandatory; compact metadata grants no cached acceptance.

Version 1 remains accepted by its existing path, including its legacy ordering
rules. Version 1 with a compact object, or version 2 with a verbose list, is
rejected. Equivalence means identical native acceptance and derived contracts
for corresponding canonical manifests; it does not promise that version 2
accepts all noncanonical legacy metadata spellings.

The emitter still retains typed patch records while resolving fixed-width
fields. Compact serialization happens during disclosed finalization, after
resolution, and reads only those records. It never rereads source bodies or
changes native instruction selection. This initial change reduces serialized
metadata; it does not claim a compact internal patch representation.

Stats instrument source lines yielded once, statement count, per-line visit
counts, tokens consumed, bytes committed, patch writes, largest transient source
operation, maximum live carries/local slots, retained body AST nodes=0,
optimizer passes=0, external subprocess invocations=0. These are implementation
instrumentation, not an independently proven single-traversal theorem. Finalizer
and checker may scan native bytes/metadata; neither reparses source bodies.
