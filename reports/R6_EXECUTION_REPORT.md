# R6 — static MMU enablement and freestanding ownership

**11 December 2026.** R6 directly emits and independently checks a single-CPU
AArch64 image that enables stage-1 translation, establishes Normal
Non-cacheable memory, and executes the existing R4 caller/owner module in that
environment. Actual QEMU9.2.0 execution covers ownership cleanup, unaligned
loads, checked arithmetic and stack failures, plus read-only, non-executable
and unmapped-page faults.

The complete isolated integration run passed **all sixteen layers**, with
Unicorn, Capstone, TLC and actual QEMU execution enabled and no skipped layer.
Copied inputs stayed unchanged, all **55 current Python input hashes** match
the executed snapshot, and all **927 fresh artifact files** passed their
inventory checks. The retained R5 layer also passed all 30 cold pre-MMU boots.

The admitted machine and source contract is
[mmu_boot/CONTRACT.md](../mmu_boot/CONTRACT.md). This remains a closed static
mapping experiment: caches stay disabled, and no dynamic mapping, SMP,
resumable exception or physical-hardware result is claimed.

## Implemented behavior

The checked-in [boot source](../mmu_boot/examples/owner.vmb) is:

```text
veyra-mmu-boot 1
platform a53-qemu-9.2-mmu-nc
import module slots 8 bytes 64 owner_ceiling 128 ceiling 176
arena mask 165
arguments index 2 offset 1 delta 2
stack_extent 15872
probe none
fn boot
enable_mmu
call module
report
end
```

The bootstrap starts from the existing pinned cold EL1h launch. It masks
exceptions, checks CurrentEL and the reset SCTLR, selects SP_EL1, installs
resident vectors, disables FP/SIMD and establishes SP/x28 entirely in registers.
It then programs MAIR, TCR and both translation-table bases, performs the
admitted synchronization and local translation/instruction invalidation
sequence, writes the full selected SCTLR value, and reads back the controls.

The profile uses MAIR=0x44, TCR=0x80a03020, TTBR0=0x40203000, TTBR1=0 and
SCTLR=0x30d80819. The SCTLR value includes the pinned Cortex-A53 RES1 fields;
it is not merely the emulator's reset value with M added. I/D caches remain
off. Setting the data alignment check off permits the already admitted
ordinary unaligned owner loads in Normal memory; SP alignment checks remain
enabled. Control encodings and primary architectural references are recorded
in the contract.

Three 4 KiB tables describe ten identity-mapped pages. All 1,536 table entries
are checked, including unused zero entries and table-parent links. There are
no block descriptors or aliases:

| Physical and virtual range | Effective EL1 permission | Role |
| --- | --- | --- |
| 0x40200000..0x40201000 | Read-only, executable | Bootstrap, imported code and vectors |
| 0x40201000..0x40202000 | Read-only, non-executable | Initialized reports and exit blocks |
| 0x40202000..0x40203000 | Read/write, non-executable | Typed ownership arena and fault marker |
| 0x40203000..0x40206000 | Read-only, non-executable | Three static translation tables |
| 0x40300000..0x40304000 | Read/write, non-executable | Reserved 16 KiB stack |

Every leaf uses Normal Non-cacheable memory and denies EL0 access. The
effective x28 floor is 0x40300200, preserving the bottom 512 bytes. The page
beginning at stack_top=0x40304000 is unmapped. Code, vector, report, stack and
table-walk storage remain resident across the MMU transition. The low 2 MiB
boot-input reservation is retained but is not mapped for later ordinary use.

After enablement, the bootstrap passes the arena provider-header base A,
index, offset and delta to the imported caller. The caller retains its R4
bank4 frame F=48 and E=48+owner_B preflight, then invokes the existing owner.
The owner takes a slot, creates and spills a view/interior pointer, checks the
offset, reads, ends the view, restores the owner and cleans up the array.
Index, empty-slot and offset failures retain their defined priority. Caller
addition overflow occurs only after successful owner cleanup. Provider release
is logical retirement; this experiment does not unmap or reallocate memory.

## Image, import and authority checking

The [emitter](../mmu_boot/emitter.py) consumes declarations and the three body
operations through one forward physical-line iterator. It emits native words,
initialized data, tables and ELF directly, retaining labels and 24 typed
fixups. It neither reads imported source nor invokes a production assembler,
linker or optimizer. Instrumentation distinguishes observed counters from
declared-zero architectural properties; diagnostics supply no verifier authority.

Each image is exactly 28,672 ELF bytes with four physical PT_LOAD segments.
The 4,096-byte text page contains 1,024 decoded instructions: 854 emitted words
and 170 imported words. Padding and all sixteen terminal vector slots are
checked. The imported text is exactly the R4 module's 680 bytes, placed at
0x40200400, with its caller entry at 0x40200618. ELF physical/file extents,
permissions, initialized bytes, header padding and absence of trailing or
zero-filled executable storage are validated explicitly.

The [checker](../mmu_boot/checker.py) was implemented without reading or
importing the new emitter. It checks every final table descriptor, effective
permission and physical identity, then every bootstrap operand, control write,
maintenance instruction, edge, vector and report reference. Metadata alone
cannot assert a page's permission or an instruction's effect.

Import validation extracts the **actual final 680 bytes**, places them in the
restricted canonical R4 projection and invokes the existing independent
checker afresh. It also decodes canonical and physical placements, compares
non-PC operands, and proves each relative branch/call target moves by the
same placement delta. Actual functions, helpers and return edges must remain
closed. This is a fixed import rule, not a general linker or a reusable
certificate theorem; an old accepted artifact or hash cannot replace checking
the final bytes.

The arena checker derives slot tags, provider headers, unique payload
ownership, disjoint nonwrapping extents and fully initialized data from the
actual loaded bytes. A reversed slot-to-buffer permutation exercises the
distinction between slot identity and payload address. Empty slots contain
ignored adversarial pointer bits. N=1..8 and K=16..256 in multiples of16 bound
the arena to one page.

[Admission](../mmu_boot/admission.py) separately binds all ten exported source
parameters to immutable caller-owned `ExpectedMMU`. Exact integer/string types
and closed schemas are required throughout. Valid coordinated contract
changes do not satisfy an unchanged external pin. Full image and interface
acceptance precede output creation and execution subprocesses.

## Actual execution and the memory-observation boundary

The [runner](../mmu_boot/run_qemu.py) uses the same fixed single-CPU QEMU9.2.0
`virt-9.2`/Cortex-A53 launch and test-only semihost calls as R5. It retains the
command, version/executable hash, generated DTB, process output/status, full
CPU trace, admission result and image/manifest hashes for every case.

Single-instruction translation blocks expose consecutive architectural
register records. The observer checks actual control readbacks, the path
across MMU enablement, masked EL1h state, continuous SP/x28 constraints,
import arguments, BL-written LR and every imported call/return's saved
context. A completion message alone cannot pass.

For imported code, the observer independently steps the actual decoded
operands against consecutive CPU-register observations. Its initialized memory
starts from admitted ELF bytes. It applies a store only when the observed next
PC establishes ordinary completion, validates every load against those bytes,
checks branch decisions and flags, and derives provider retirement from the
resulting memory. Labels select verified boundaries; they never manufacture
memory writes, initialization or ownership effects.

The final arena is therefore a **trace-driven reconstruction**, not a separate
QEMU memory dump or physical-hardware readback. The source evaluator uses the
independent caller/owner source semantics and initial arena, without importing
the new emitter, decoder or verifier. Tests compare all reconstructed arena
bytes, outputs, failure priority and retirement counts with that source result.
The actual machine engine, decoder, observer and source oracle remain trusted
implementations for this finite evidence.

The default image returned result **7013308834913456904**, failure0 and
released4, restoring SP=0x40304000, x28=0x40300200, FP=0 and
LR=0x40200128. Its trace contained 360 CPU records, 99 imported memory events
and one unaligned arena load.

Six admitted probes execute before the ownership call. Each must reach the
actual current-EL SPx synchronous vector, read the expected ESR/ELR/FAR, and
terminate without touching the arena or constructing an ordinary frame:

| Probe | Expected fault | Observed ESR |
| --- | --- | --- |
| Store to text | Level-3 write permission fault | 0x9600004f |
| Store to report page | Level-3 write permission fault | 0x9600004f |
| Store to a table page | Level-3 write permission fault | 0x9600004f |
| Execute arena marker | Level-3 instruction permission fault | 0x8600000f |
| Execute read-only report page | Level-3 instruction permission fault | 0x8600000f |
| Load from stack_top | Level-3 translation fault | 0x96000007 |

The read-only execution probe checks PXN independently of writable-page WXN.
Outer stack failure reaches BRK#0x51 with ESR=0xf2000051 and
ELR=0x402006a4 before any frame/arena store. FAR is not treated as an
authoritative BRK operand. Unexpected exceptions, an inner owner stack abort,
wrong syndrome/address, incomplete traces or a wrong process exit fail the gate.

## Executed focused gate

The tests were written from the frozen contract without reading the new
emitter or checker source. The full focused run passed with no skips:

| Check | Result |
| --- | ---: |
| Test methods | 20 passed |
| Static N/K source shapes | 128 accepted |
| Actual-byte/table/control/import/arena/fault mutations | 230 rejected |
| Float substitutions for integer authority | 567 rejected |
| Boolean substitutions for integer authority | 23 rejected |
| Integer substitutions for Boolean signedness | 55 rejected |
| Independent Capstone decoding | 1,024 words |
| Actual QEMU cases | 42 passed |
| Ordinary successes | 20 |
| Index / empty-slot / offset / arithmetic failures | 3 / 3 / 3 / 1 |
| Outer pre-store stack aborts | 5 |
| Architectural fault cases | 7 |
| Observed imported memory events | 2,812 |
| Observed unaligned loads | 13 |

The seventh architectural-fault case verifies probe priority over an otherwise
insufficient stack. Other cases include exact and insufficient credit, high
u64 inputs, maximum K, empty/full/sparse occupancy, nonidentity payload mapping
and unaligned boundary reads. Mutations cover omitted maintenance, wrong
register/control bits, leaf permissions, extra aliases, table parents,
containers, import bytes, live/initialized arena state and fault/vector paths.
Counts from overlapping suites are not added into a claim of independent proof.

### Integration correction retained as a regression

The first actual QEMU smoke failed. The initial new contract and emitter
passed x0=A+16, confusing slot storage with the existing callable ABI's arena
provider-header base A. The imported routine adds16 itself. Execution returned
the wrong failure/count, left the array provider live and changed an unintended
cell. The trace-driven memory observer rejected the result.

The prior R4 contract confirmed the error. The R6 contract, emitter and checker
were corrected to x0=A; the checker now names both `entry_arena_base=A` and
`slots_pointer=A+16`. The original wrong literal rejects, and tests assert the
actual imported-entry register as well as a coordinated argument mutation.
The subsequent full focused run used freshly emitted corrected images, without
in-memory patching. The old failed smoke remains separate diagnostic evidence;
it is not included among successful executions. This was an admission
composition defect caught by execution, not evidence that the first contract
was sound because its template matched.

## Reproduction and integration evidence

The complete isolated repository gate requires sixteen layers, including the
new MMU layer and the preceding R5 boot layer. Each boot layer must supply its
own positive exact-integer execution count, matching case list and passed
execution record for every case. The wrapper's 14 regression tests cover
missing evidence, stale outputs, input changes and dependency/build-record
binding. Historical R1 results and the root SHA256SUMS remain unchanged.

The completed integration retained the preceding 1,316 composed native cases,
86,208 body-correspondence cases and 3,296-state fixed lifecycle model, alongside
R5's 30 and R6's 42 actual QEMU executions. The local runtime was Linux x86-64,
Python3.12.16, OpenJDK21.0.13.1, Unicorn2.1.4 and Capstone5.0.6, with the
hash-pinned TLA+v1.7.4 JAR. New code was frozen before the isolated run;
this report and plan were completed afterward from its retained results.

Build the example with standard-library dependencies:

```sh
python -m mmu_boot.demo --out .ci-artifacts/mmu-demo
```

Run the focused layer using the pinned QEMU provisioned by the existing setup
tool, or reproduce all layers:

```sh
python tools/setup_qemu.py --directory ../veyra-qemu --jobs 2
python mmu_boot/tests.py --qemu ../veyra-qemu/build/qemu-system-aarch64
python tools/ci_verify_tests.py
python tools/ci_verify.py --artifacts .ci-artifacts/r6-reproduction \
  --qemu ../veyra-qemu/build/qemu-system-aarch64 \
  --qemu-build-record ../veyra-qemu/qemu-build.json
```

Use a new or empty output directory. The [README](../README.md) lists the host
build prerequisites, pinned Python test dependencies and optional reuse of
the hash-pinned TLC JAR. `--without-qemu` explicitly omits execution and cannot
reproduce the full gate.

Local QEMU was built from upstream v9.2.0 commit
`ae35f033b874c627d81d51070187fbf55f0bf1a7`, tree
`4a14da021169b648620916239c3589ac5333d65b` and the four pinned subprojects.
Its observed executable SHA-256 was
`f73221cb18fa8cfa9be76f5c404b8b30482fbfd4b76266eeb8de4f0fbeffeab9`.
The local build used task-owned matching GLib development/runtime packages
and a runtime library path. This identifies the executed local binary; it is
not a cross-host reproducible binary hash. Host tools/libraries and QEMU remain
trusted. The unchanged setup tool's source/build/cache validation passed, and
the full wrapper binds and retains its build record.

Fresh full-run evidence is recorded under `.ci-artifacts/r6-full/`, including
`verification.json`, `provenance.json`, `inputs.json`, `SHA256SUMS`, all sixteen
layer logs and both boot layers' execution files. GitHub Actions executes the
same mandatory full gate on the published commit and uploads fresh verification
evidence plus separate QEMU build diagnostics. Generated logs and binaries are
not committed as new historical fixtures.

## Remaining boundary and next step

This establishes finite execution evidence for the selected static translated
QEMU profile. It does not prove a general native safety or source-preservation
theorem. Cold reset, one CPU, no other writer, the initialized arena, resident
physical ranges, the decoder/checker, QEMU and test-only semihosting are explicit
premises or trusted implementations.

QEMU flushes some TLB state implicitly on SCTLR writes. Successful execution
alone therefore cannot establish that an omitted maintenance instruction would
be correct on hardware; the independent exact-sequence mutation gate is
separate evidence. Non-cacheable attributes and disabled caches deliberately
leave physical coherency, warm handoff, cache maintenance and latency untested.

The next gate is a small independently checked resumable entry/context
transition, initially on one CPU, with exact saved-state and linear continuation
ownership. Distinct user/kernel records, permitted return state, SP selection,
x28 and resource retention must precede preemption, migration or root
retirement. The existing finite lifecycle model is useful input to that work,
not an instruction-level refinement proof. General closures, dynamic mapping,
DMA, hostile-device confinement, reusable certificates and the RFC performance
gates remain outside R6.
