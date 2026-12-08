# R5 — independently checked single-CPU cold boot

**8 December 2026.** R5 completes the first freestanding artifact gate: a
directly emitted AArch64 ELF boots from reset in pinned QEMU, establishes its
stack and x28 floor, executes one guarded scalar routine, and terminates with
independently checked execution evidence. The complete isolated integration
run passed **all fifteen layers**, with Unicorn, Capstone, TLC and actual QEMU
execution enabled. No layer was skipped. Copied inputs stayed unchanged,
all 47 current Python input hashes match the executed snapshot, and all
419 files in its fresh artifact inventory verified.

The exact admitted program and machine contract are in
[boot/CONTRACT.md](../boot/CONTRACT.md). This report records local execution;
GitHub Actions runs the same complete gate on the published commit and uploads
its own fresh evidence and QEMU build diagnostics.

## Implemented behavior

The [source example](../boot/examples/add.vboot) is:

```text
veyra-boot-spike 1
platform a53-qemu-9.2-pre-mmu
inputs 40 2
stack_extent 15872
probe none
declare main bank0 ceiling 2048
fn main
local scratch 64
checked_add
return
end
```

The bootstrap masks exceptions, checks the expected exception level and cold
SCTLR state, selects SP_EL1, installs resident vectors, disables FP/SIMD, and
establishes SP, x28 and FP entirely in registers. It then supplies the two
declared u64 operands and makes an actual BL into the guarded routine. That
routine checks the available extent before any frame store, saves FP/LR,
allocates F, performs checked addition and restores the frame on return.
Arithmetic overflow returns a separate status and a zero result.

Scratch extent is 0..1024 bytes in steps of 16. The routine uses bank0,
F=16+scratch, K=0 and E=F. Its declared ceiling B must cover F. The effective
x28 floor preserves 512 bytes below all admitted ordinary frames. Insufficient
headroom branches directly to the stackless terminal report without storing
a frame or executing the addition.

All sixteen 128-byte vector slots are present and checked. Each branches to
the same resident terminal handler, which uses no stack, helper, allocation or
return. The explicit `sync_before_stack` test variant executes BRK after VBAR
installation but before SP/x28 establishment. Its actual execution reaches the
current-EL SPx synchronous vector and terminates without an ordinary frame.
Only that synchronous vector is exercised dynamically in this milestone;
the other slots are validated from the final bytes.

Completion uses only the explicitly admitted QEMU semihost operations
SYS_WRITE0 and A64 SYS_EXIT. Each report and exit block is initialized static
data. The normal API does not expose unchecked guest images, arbitrary QEMU
options or guest filesystem semihost operations.

## Direct emission and complete-image checking

The [emitter](../boot/emitter.py) consumes the source once through a forward
physical-line iterator. Its three body operations emit native words as they
are encountered. Declarations determine the entry profile before the body;
closure resolves F and typed branch/call fields. It retains output bytes,
declared values, labels and fixups, without a body AST, optimizing IR, source
replay, assembler or external linker.

Each artifact contains exactly 8,448 ELF bytes, one 4,096-byte text/vector
page and 256 initialized report bytes. The entire text page contains 1,024
decoded instructions, including checked padding. There are 33 typed fixups:
two F chunks, fifteen ordinary branches/calls and sixteen vector branches.
File, virtual and physical loading extents are validated, including p_paddr;
an executable zero-fill tail, unexplained trailing bytes or a load alias is
rejected.

The [checker](../boot/checker.py) was implemented independently from the new
emitter. It checks the complete final container, decoded instruction operands,
control/stack sequence, call, arithmetic/carry branch, frame restoration,
reports, static pointers and all vector slots. It derives memory-access,
call and x28-write locations from the decoded instructions. Numeric authority
fields require the exact declared integer or Boolean type. Operations and
instrumentation remain untrusted diagnostic metadata.

[Admission](../boot/admission.py) separately binds the verifier-rederived
interface to immutable caller-owned
`ExpectedBoot(left, right, scratch, B, stack_extent, probe)`. A coordinated valid
change of operands or ceiling can establish a different valid artifact; it
cannot satisfy an unchanged caller pin. Full checking and interface binding
precede output creation and every execution subprocess.

This is a closed instruction-recipe gate. It establishes neither a generic
native CFG calculus nor a general compilation-preservation theorem.

## Actual execution evidence

The [runner](../boot/run_qemu.py) uses a fixed QEMU9.2.0 launch with
`virt-9.2`, Cortex-A53, one CPU, 128 MiB RAM, EL2/EL3 disabled, TCG and the
generic ELF loader. Translation and caches remain disabled. The low 2 MiB of
RAM are reserved for boot input, and a separately generated DTB's header and
total size are checked against that reservation. The observed DTB total size
was 1,048,576 bytes.

Every case retains the actual command, executable version/hash, image and
manifest hashes, process output/status, generated DTB and complete raw CPU
trace. Single-instruction translation blocks make the architectural register
observations explicit. They are diagnostic instrumentation and provide no
performance result.

The trace observer checks the complete expected PC path and masked EL1h state,
observed CurrentEL/SCTLR, register-only SP setup and continuously established
x28. At ordinary entry it checks the actual operands, SP, FP and BL-written LR.
It checks the first frame store, allocated depth, carry result, returned status
and restored SP/FP/LR/x28. It also checks the actual operands and initialized
pointers at both semihost calls. A printed completion message alone cannot pass.
Timeout, missing or unexpected output, a wrong exit status, malformed or
incomplete trace, and excessive trace size fail the gate.

The [source oracle](../boot/oracle.py) parses and evaluates the scalar source
without importing the emitter, decoder or verifier. Tests compare this result
with the actual execution outcome. The 40+2 example returned 42 with restored
SP=0x40304000, x28=0x40300200, FP=0 and LR=0x40200080.

| Check | Executed result | Coverage |
| --- | ---: | --- |
| Full isolated integration | 15 / 15 layers passed | External execution, QEMU and TLC; no skips |
| Boot test methods | 19 passed | Source, native image, interface, execution and boundaries |
| Source/frame shapes | 130 accepted | Every admitted scratch extent with both probe modes |
| Actual-byte/container/context mutations | 97 rejected | ELF loading, controls, guards, frame, call, arithmetic, reports and vectors |
| Float substitutions for integer authority | 302 rejected | Nested manifest fields included |
| Equal-valued Boolean substitutions for integer authority | 5 rejected | Numeric equality supplies no authority |
| Integer substitutions for Boolean signedness | 33 rejected | Every typed fixup |
| Independent Capstone decoding | 1,024 instructions | Complete text/vector page |
| **Actual QEMU boots** | **30 passed** | **14 success, 7 overflow, 6 stack abort, 3 diagnostic exception** |
| Existing composed native cases | 1,316 passed | R4 callable/ownership regression |
| Existing body correspondence | 86,208 cases passed | R3 view/Ptr/body and cleanup-join regression |
| Existing lifecycle model | 3,296 fixed states | Python and TLC; defective variants still detected |
| CI evidence-isolation tests | 13 passed | Fresh reports, nonempty QEMU evidence, dependency and build-record binding |
| Fresh artifact inventory | 419 files verified | No copied input changed during execution |

The boot cases cover exact and insufficient frame headroom, minimum/maximum
scratch extents, unsigned boundary values and carry, high operand halfwords,
and the pre-stack exception variant. The mutation corpus includes coordinated
byte-plus-metadata changes; rehashing a changed image does not restore acceptance.
Counts from overlapping suites are not added into a claim of independent
assurance.

Two integration-review findings were repaired before the complete run. The
source oracle now uses the same LF physical-line boundary as the emitter;
CRLF is accepted, while bare CR and U+2028 cannot separate statements. The CI
wrapper now requires a positive exact-integer QEMU case count, a matching list
and a passed execution result for every case. A report that merely says QEMU
was requested cannot become a full execution gate.

## Pinned tool and reproducible evidence

The actual local QEMU was built from upstream v9.2.0 commit
`ae35f033b874c627d81d51070187fbf55f0bf1a7`, tree
`4a14da021169b648620916239c3589ac5333d65b` and its four pinned subprojects.
Its observed executable SHA-256 was
`c513b90a9bc13e56b4cee45e0573ba72f5c1af3fac61cdf70725d86ad585fb11`.
The local build used a separately provisioned GLib library path; this is a
local executable identity, not an expected cross-host reproducible binary hash.

[tools/setup_qemu.py](../tools/setup_qemu.py) provisions the pinned source,
minimal aarch64-softmmu configuration and four version-pinned Python build
tools. Cache reuse checks source/tag/tree/subproject identities, tracked-file
cleanliness, Meson overlays, saved configure arguments, setup-script digest
and actual executable hash/version. Host compilers, libraries and build tools
remain trusted. The CI wrapper binds the supplied build record to the actual
executable and current recipe, and retains it as observed provenance, not a
signed build attestation. QEMU source compilation is a test-dependency build;
production VEYRA emission still uses no assembler or external compiler.

On Ubuntu24.04, reproduce with:

```sh
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libglib2.0-dev zlib1g-dev openjdk-21-jre-headless
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python tools/setup_qemu.py --directory ../veyra-qemu --jobs 2
.venv/bin/python tools/ci_verify_tests.py
.venv/bin/python tools/ci_verify.py --artifacts .ci-artifacts/r5-reproduction \
  --qemu ../veyra-qemu/build/qemu-system-aarch64 \
  --qemu-build-record ../veyra-qemu/qemu-build.json
```

Choose a new or empty evidence directory. The boot layer alone is
`.venv/bin/python boot/tests.py --qemu ../veyra-qemu/build/qemu-system-aarch64`.
`--without-qemu` explicitly omits execution and cannot reproduce the full gate.
Build the example without test dependencies using
`python -m boot.demo --out .ci-artifacts/boot-demo`.

The complete local run used Python3.12.16, OpenJDK21.0.13.1, Unicorn2.1.4 and
Capstone5.0.6 on Linux x86-64, reusing an installed package target and the
hash-pinned TLC v1.7.4 JAR. Fresh evidence is under `.ci-artifacts/r5-full/`:
`verification.json`, `provenance.json`, `inputs.json`, `SHA256SUMS`, all layer
logs, `boot/results/summary.json`, and each boot's raw execution files.
GitHub CI builds or validates its own QEMU dependency and uploads separate
full-suite evidence and build diagnostics. Historical R1 reports and the root
SHA256SUMS retain their original scope.

## Remaining boundary and next step

This is a cold single-CPU scalar boot profile. Reserved physical extents,
absence of other writers, the exact reset/loader environment, the checked
decoder/recipes, source oracle, QEMU and semihost implementation remain premises
or trusted implementations. MMU-off ELF permissions classify verifier ranges;
they do not provide hardware W^X or service isolation.

The existing ownership routine is deliberately excluded. Its unaligned reads
require a separately established Normal-memory environment. The next milestone
must pin and check MAIR/TCR/TTBR/SCTLR values, concrete static tables and alias
permissions, resident instruction/stack ranges spanning enablement, and the
maintenance sequence. Only then should a boot image import the R4 caller and
owner with their arena/provider premises explicitly established.

No resumable exception entry, EL0, native SMP, mapping retirement, DMA,
physical Cortex-A53 cache/timing test or RFC performance result is claimed.
The finite lifecycle model remains an abstract experiment; it is not a
refinement proof for this native bootstrap.
