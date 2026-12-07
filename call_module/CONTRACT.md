# R4 closed callable composition — contract v1

This contract is the shared input to separately implemented emitter and checker.
The checker must not import/read the emitter or its encoding tables. This is one
closed scalar caller importing the existing native-owner implementation. It is
not a general linker, generic scalar-module ABI or credited-entry conversion.

## Interface and ownership

Entry arguments: x0=A (the existing typed arena), x1=I, x2=O, x3=D. I/O/D are
arbitrary exact u64 values. The resident Normal-memory, nonwrapping, disjoint
arena/stack/image and no-fault/no-concurrency premises of
`native_owner/CONTRACT.md` apply. Entry SP is aligned; x28 is the trusted floor.

The caller transfers its entire unique Slots/array resource to owner.main at
one actual direct BL. There is no retained owner alias or later arena access.
Every nonterminal owner return has already retired all initial Full buffers and
the array. Owner failures 1/2/3 propagate unchanged, taking precedence over
scalar arithmetic. On owner success the caller adds D to the returned u64 with
checked unsigned overflow. Success returns x0=sum,x1=0; overflow returns
x0=0,x1=4. In all nonterminal cases x2 retains the actual buffer retirement count.
The caller preserves x18..x30 and SP; x28 is continuously reserved.

Caller bank4 is fixed: x19..x22 saved, F=48. x19 retains entry D across the owner
call. The source declares C=owner_B before the body, E=F+C, and B>=E. N is 1..8,
K is 16..256 aligned16, owner_B is 128..1048576 aligned16, and B is aligned16
in E..16777216. E must fit the two fixed 16-bit materialization fields and be
at most2097152. The caller checks incoming_SP>=x28 and incoming_SP-x28>=E before
any frame or arena write. It allocates F, leaving at least owner_B. The imported
owner entry remains guarded with actual E_owner=128<=owner_B; its existing
helpers remain credited(16). Thus an inner stack abort is unreachable under the
admitted outer preflight. It is an integrity failure if observed, not an ordinary
outer stack failure. Outer failure is BRK#0x51 before all stores, retaining inputs.

## Source and single traversal

```text
veyra-call-spike 1
import owner slots N bytes K ceiling owner_B
declare main bank4 cleanup_credit C ceiling B
fn main
carry delta arg3
call owner
add_result delta
return
end
```

The four body operations occur exactly once in this order. All imports/header
values precede the body; C must equal owner_B. Numbers accept decimal or0x hex.
Comments start with #. The parser consumes one forward line iterator and emits
at each operation. Limits: 1048576 total UTF-8 bytes, 16384 physical LF lines,
16384 characters per line including its newline. No AST, retained source body,
body replay, optimizing IR, external assembler/linker or subprocess is used.

`compile_source(text, owner_elf, owner_manifest) -> Artifact(elf,manifest,stats)`
imports one previously compiled native artifact. It never recompiles its source.
Imported bytes and manifest are untrusted final-image inputs; emission is not
admission. Statistics distinguish imported bytes from newly committed instructions
and actual parser/fixup counters from declared-zero architecture diagnostics.

## Image and exact caller recipe

The owner prefix retains RVA/file-offset4096..4632 (536 bytes, 134 instructions).
Caller text begins immediately at4632, with no padding or extra data. Outer ELF
uses the existing two-segment static ET_DYN container: RO headers176 bytes,
RX text at4096, equal file/memory extents, no tail, and entry=caller start.

Caller prologue is the scalar bank4 guarded E/F recipe:

```text
MOVZ x15,E.lo16; MOVK x15,E.hi16,LSL#16
ADD x16,SP,#0; SUBS x16,x16,x28; B.LO stack_abort
SUBS XZR,x16,x15; B.LO stack_abort
MOVZ x15,F.lo16; MOVK x15,F.hi16,LSL#16; SUB x15,x15,#16
STP x29,x30,[SP,#-16]!; ADD x29,SP,#0
SUB x16,x29,x15; ADD SP,x16,#0
STUR x19,[x29,#-8]; STUR x20,[x29,#-16]
STUR x21,[x29,#-24]; STUR x22,[x29,#-32]
body_start/carry_delta: MOV x19,x3
call_owner: BL 4096
after_call: SUBS XZR,x1,#0; B.NE epilogue
add_result: ADDS x0,x0,x19; B.CS overflow
return: B epilogue
overflow: MOVZ x0,#0; MOVZ x1,#4; B epilogue
epilogue: LDUR x19,[x29,#-8]; LDUR x20,[x29,#-16]
          LDUR x21,[x29,#-24]; LDUR x22,[x29,#-32]
          ADD SP,x29,#0; LDP x29,x30,[SP],#16; RET x30
stack_abort: BRK#0x51
```

Labels are exactly `caller`, `body_start`, `carry_delta`, `call_owner`,
`after_call`, `add_result`, `return`, `overflow`, `epilogue`, `stack_abort`.
The whole caller is 36 instructions/144 bytes; final text is680 bytes and final
ELF is4776 bytes. Fixups are four F/E fields, six branch19/26 fields and one
call26 field: eleven typed records. Targets use `caller:E`, `caller:F`,
`caller:stack_abort`, `caller:epilogue`, `caller:overflow`, `owner:main`.
F/E pair identifiers are `caller:E`/`caller:F`. Fields use the existing typed
fixup masks, scales, ranges and schema. Every fixup offset is relative to the
outer text RVA4096; imported owner fixups remain in the nested manifest and
are neither rebased nor patched. Closure/finalization inspects native fixups and
declared symbols only; it never consumes source/debug operations again.

## Manifest and independent whole-image checking

`format="veyra-call-spike-1"`; top-level exact integer fields:
`N,K,owner_B,C,B,F,E,entry,text_rva,text_size,ro_size`.
`owner_manifest` is the imported owner manifest. `labels` contains the exact
caller labels above. `functions` is the rederived owner function list with names
prefixed `owner.` followed by `{name:"caller",start:4632,end:4776}`.
`fixups` contains only the eleven caller records. `operations` and `stats` are
untrusted diagnostics and do not supply checking facts. All numeric authority
fields, including nested function/label/fixup coordinates, require exact `int`
(not bool/float). Fixup `signed` is exact bool; absent frame target is null.

`verify_image(elf,manifest)->dict` validates the complete final ELF first. It
constructs the owner verifier's canonical standalone container around the EXACT
final prefix bytes, and verifies that image with the nested owner manifest.
It accepts no separate original ELF, source, digest, supplied verdict or cached
certificate. The wrapper's import N/K/owner_B must equal the child verifier's
actual exported interface. The old owner verifier, decoder and native_flow may
be reused; the caller checker must remain independent of emission.

This projection is restricted to the owner profile's unchanged RVA4096 prefix:
all decoded branches/calls stay inside its declared functions, returns use its
admitted ABI, and no absolute/ADRP/table/code-data references leave the prefix.
The outer and projected RX bytes are identical over the full owner extent.
The synthetic headers are a verifier adapter, not bytes executed or trusted in
place of the final image. Full outer container/permission/entry checks remain
separate and mandatory. This is not parametric certificate reuse.

The caller checker decodes actual operands/targets and validates the closed
recipe. At the actual BL it establishes original A/I/O arguments, retained D,
unique Slots transfer and F+owner_B<=B with actual E=F+owner_B. It consumes the
callee postcondition derived from the verified native implementation and checks
actual status/result/count flow thereafter, including checked-add/overflow and
context restoration. Evidence must be linked to inspected instructions; do not
append a disconnected hardcoded resource proof after a template match. A closed
recipe derivation does not claim a generic native resource CFG engine.

An accepted result exposes `interface={N,K,owner_B,B}`, `frame={F,E,C,B}`,
reconstructed `labels`, `functions`, `owner` (the complete accepted child verdict),
and `call_boundary={pc,target,return_pc,caller_frame,retained_credit,owner_abort}`.
`ExpectedInterface(N,K,owner_B,B)` is immutable and exactly typed.
`verify_for_interface(elf,manifest,expected)` pins those values independently
from candidate metadata, distinguishing image rejection from interface mismatch.

## Execution and evidence

`execute(elf,manifest,arena,index,offset,delta,*,expected_interface,extent=None,
bias=0x10000000)` always verifies and binds the caller-owned expectation before
constructing Unicorn. Default extent is the verified E. The arena binds to N/K.
Actual outer/inner entry and return observations must be verifier-derived.
Owner lifetime hooks retain their unchanged authenticated coordinates. A call
boundary observer checks original arguments, SP/credit, return context, final
retirement memory and count. Normal execution never accepts a supplied verdict.

The independent source/resource evaluator composes the owner source semantics
with the declared caller preflight and checked addition, without reading the
emitter, native decoder or verification result. Differential tests compare
result/status/count AND complete arena bytes. Cover all owner failures, success,
overflow, failure priority, unaligned reads, exact/insufficient headroom, both
low and high MOVK chunks, nondefault load biases, malformed interfaces/metadata,
actual final-byte callee mutations, wrong targets and return/stack mutations.

The new gate does not broaden the accepted owner operation language, invent a
formal soundness theorem, or establish boot/SMP/DMA or performance claims.
