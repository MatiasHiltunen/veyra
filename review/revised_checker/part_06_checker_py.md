# R1 revised checker: native_owner/checker.py

Part 06; payload lines 367–395. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 18514; source SHA-256: `81345d763c9729ebe5ff60c23184af558381e7a254c1987c2596b98b491aaa16`.

Payload encoding: utf-8; payload bytes in this part: 2077; payload SHA-256: `a12ebf918d38b29e4056b656ef57186772128cd629204c70f6e68ee99a77369f`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
                "arena_alignment": "A is 16-byte aligned; slot/provider u64 fields are aligned",
                "provider": "array live=1/count=0; each Full has one unique live=1/count=0 provider; all other blocks inactive/count=0",
                "ownership": "all live initialized buffer owners occur exactly once in Full slots; tags are 0 or 1; Empty payload bits inactive",
                "regions": "arena, provider headers, cells, buffers, image and stack are disjoint as specified; extents nonwrapping",
                "environment": "resident Normal RAM; ordinary unaligned loads enabled/alignment checking disabled; no external observer/mutation",
                "stack": "aligned incoming SP, trusted x28 floor, admitted mapping and initialized FP/LR/preserved registers"},
            **flow,
            "postcondition": "Every nonterminal outcome retires each initial Full buffer and the array exactly once; status/result preserved; x2 counts only buffers",
            "terminal_entry_failure": "BRK #0x51 before any frame/arena write; incoming resources retained",
            "limitations": ["closed operation order and provider representation, not a general compiler/allocator",
                            "executable local-rule derivation, not a mechanized preservation/soundness theorem",
                            "typed input precondition is supplied by caller; invalid raw arenas are outside scope",
                            "single-threaded resident memory; no exceptions, concurrency or OS guarantees",
                            "scalar decoder/ELF parser reused; external ISA execution evidence reported separately"]}


def main() -> None:
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("elf", type=Path)
    p.add_argument("manifest", type=Path)
    args = p.parse_args()
    result = verify_image(args.elf.read_bytes(), json.loads(args.manifest.read_text()))
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["accepted"] else 1)


if __name__ == "__main__":
    main()
<!-- PAYLOAD END -->
````
