# ORIGINAL snapshot: spike/checker.py

Part 02; payload lines 323–587. These are original bytes, not revised code or review conclusions.

Source byte length: 43110; source SHA-256: `98c56004d9e00249d553598f1bcd1810de090e092bf4567ee104c7ef91f64f71`.

Payload encoding: utf-8; payload bytes in this part: 16487; payload SHA-256: `bd3fa742feb099227190870c0d6a1896c1e792b801e6e93298927537d2fc44d5`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
        F = _chunks(code, 7, 15)
        expect(code[9], "sub_imm", rd=15, rn=15, imm=16, flags=False)
        expect(code[10], "stp", rd=29, rt2=30, rn=31, imm=-16, mode="pre")
        expect(code[11], "add_imm", rd=29, rn=31, imm=0, flags=False)
        expect(code[12], "sub_reg", rd=16, rn=29, rm=15, shift=0, flags=False)
        expect(code[13], "add_imm", rd=31, rn=16, imm=0, flags=False)
        for j, reg in enumerate(saved):
            expect(code[14 + j], "stur", rd=reg, rn=29, imm=-8 * (j + 1))
        K = integer(f.get("K"), f"{name} cleanup credit", 0, MAX_FRAME)
        B = integer(f.get("B"), f"{name} ceiling", 16, 16 * MAX_FRAME)
        need(F % 16 == K % 16 == B % 16 == 0 and 16 + nsave * 8 <= F <= MAX_FRAME,
             f"{name} frame/credit/ceiling alignment or range violation")
        need(E == F + K <= 2 * MAX_FRAME and E <= B,
             f"{name} F/E separation, credit equation or admission ceiling violation")
        need(f.get("F") == F and f.get("E") == E, f"{name} final F/E materializations disagree with metadata")
        for j, (kind, value) in enumerate((("headroom_E_lo16", E & 65535), ("headroom_E_hi16", E >> 16))):
            native_sites[start + j * 4] = {"kind": kind, "value": value, "target_rva": None,
                                         "target": f"{name}:E", "pair": f"{name}:E"}
        for j, (kind, value) in enumerate((("frame_F_lo16", F & 65535), ("frame_F_hi16", F >> 16))):
            native_sites[start + (7 + j) * 4] = {"kind": kind, "value": value, "target_rva": None,
                                               "target": f"{name}:F", "pair": f"{name}:F"}
        locals_ = f.get("locals")
        need(type(locals_) is list, f"{name} locals are not a list")
        local_offsets: set[int] = set()
        local_names: set[str] = set()
        next_offset = nsave * 8 + 8
        for local in locals_:
            need(type(local) is dict, "local declaration is not an object")
            size = integer(local.get("size"), "local size", 8, MAX_FRAME)
            local_name = local.get("name")
            need(type(local_name) is str and local_name and local_name not in local_names and size % 8 == 0,
                 "invalid local name or cell-alignment")
            need(local.get("first_offset") == next_offset, "local extents overlap or skip their canonical allocation")
            need(next_offset + size - 8 <= F - 16, "declared locals exceed actual allocated frame")
            local_names.add(local_name)
            local_offsets.update(range(next_offset, next_offset + size, 8))
            next_offset += size
        canonical_F = ((16 + nsave * 8 + sum(local["size"] for local in locals_) + 15) // 16) * 16
        need(F == canonical_F, f"{name} actual F is not the independently accumulated frame extent")
        need(all(8 * nsave < off <= F - 16 for off in local_offsets), "local access authority exceeds F or overlaps saves")
        carries = f.get("carries")
        need(type(carries) is dict and all(type(k) is str and k for k in carries), "invalid carry map")
        registers = list(carries.values())
        need(all(type(r) is int for r in registers) and registers == available[:len(registers)],
             "carry map violates fixed header-selected bank")
        allowed = set(registers)
        initialized: set[int] = set()
        cells_initialized: set[int] = set()
        calls: list[dict] = []
        args_available = True

        def reg_read(r: int | None) -> None:
            need(r in initialized, f"{name}: read of uninitialized/noncarry x{r}")

        def reg_write(r: int | None) -> None:
            need(r in allowed, f"{name}: write outside declared carry bank x{r}")
            initialized.add(r)

        def local_access(ins: Instruction, off: int, load: bool) -> None:
            need(off in local_offsets, f"{name}: memory access is outside a declared local cell or overlaps frame saves")
            if load:
                need(off in cells_initialized, f"{name}: uninitialized local read at FP-{off}")
                reg_write(ins.rd)
            else:
                reg_read(ins.rd)
                cells_initialized.add(off)

        pc = body_start
        while pc < ret_start:
            ins = bypc[pc]
            remain = (ret_start - pc) // 4
            if ins.op == "mov_reg" and ins.rd in allowed:
                need(ins.rm in (0, 1) and args_available, f"{name}: invalid argument carry initialization")
                reg_write(ins.rd)
                pc += 4
            elif ins.op == "movz" and ins.rd in allowed:
                need(remain >= 4, "truncated carry literal")
                _chunks([bypc[pc + 4 * j] for j in range(4)], 0, ins.rd, 4)
                reg_write(ins.rd)
                pc += 16
            elif ins.op == "add_reg":
                need(remain >= 2, "truncated checked add")
                expect(ins, "add_reg", flags=True, shift=0)
                reg_read(ins.rn)
                reg_read(ins.rm)
                reg_write(ins.rd)
                expect(bypc[pc + 4], "b_cond", cond=2, target=overflow)
                pc += 8
            elif ins.op in ("stur", "ldur"):
                expect(ins, ins.op, rn=29)
                local_access(ins, -ins.imm, ins.op == "ldur")
                pc += 4
            elif ins.op == "movz" and ins.rd == 15:
                need(remain >= 4, "truncated large-local address recipe")
                seq = [bypc[pc + j * 4] for j in range(4)]
                off = _chunks(seq, 0, 15)
                need(off > 256, "noncanonical large-local address recipe")
                expect(seq[2], "sub_reg", rd=16, rn=29, rm=15, shift=0, flags=False)
                need(seq[3].op in ("str", "ldr"), "large-local recipe has unsupported access")
                expect(seq[3], seq[3].op, rn=16, imm=0)
                local_access(seq[3], off, seq[3].op == "ldr")
                pc += 16
            elif ins.op == "mov_reg" and ins.rd == 0:
                need(f["bank"] != "bank0", "helper-free bank0 contains a call")
                need(remain >= 6, "truncated call recipe")
                reg_read(ins.rm)
                second = bypc[pc + 4]
                expect(second, "mov_reg", rd=1)
                reg_read(second.rm)
                transfer = bypc[pc + 8]
                if transfer.op == "bl":
                    need(transfer.target in fn_by_start, "direct call does not name an admitted entry")
                    target = fn_by_start[transfer.target]
                    need(F + target["B"] <= B, f"{name}: direct call exceeds finite stack ceiling")
                    call = {"kind": "direct", "pc": transfer.pc, "target": target["name"]}
                    tail = pc + 12
                else:
                    need(remain >= 10, "truncated relative CodeRef recipe")
                    expect(transfer, "adrp", rd=15)
                    low = bypc[pc + 12]
                    expect(low, "add_imm", rd=15, rn=15, flags=False)
                    need(0 <= low.imm <= 4095, "CodeRef ADD is not a low-12-bit field")
                    cell = transfer.target + low.imm
                    need(cell in cell_info, "CodeRef cell does not belong to a validated immutable table")
                    t, index, target_rva = cell_info[cell]
                    expect(bypc[pc + 16], "ldrsw", rd=16, rn=15, imm=0)
                    expect(bypc[pc + 20], "add_reg", rd=17, rn=15, rm=16, shift=0, flags=False)
                    expect(bypc[pc + 24], "blr", rn=17)
                    need(F + t["B"] <= B, f"{name}: indirect call exceeds table stack ceiling")
                    call = {"kind": "indirect", "pc": pc + 24, "table": t["name"], "index": index}
                    native_sites[transfer.pc] = {"kind": "adrp21", "value": (cell & ~4095) - (transfer.pc & ~4095), "target_rva": cell,
                                                "target": f"cell:{t['name']}:{index}", "pair": f"{name}:adrp:{transfer.pc}"}
                    native_sites[low.pc] = {"kind": "add_lo12", "value": cell & 4095, "target_rva": cell,
                                           "target": f"cell:{t['name']}:{index}", "pair": f"{name}:adrp:{transfer.pc}"}
                    tail = pc + 28
                expect(bypc[tail], "sub_imm", rd=31, rn=1, imm=0, flags=True)
                expect(bypc[tail + 4], "b_cond", cond=1, target=epilogue)
                result = bypc[tail + 8]
                expect(result, "mov_reg", rm=0)
                reg_write(result.rd)
                calls.append(call)
                args_available = False
                pc = tail + 12
            else:
                raise Rejected(f"{name}: instruction at {pc:#x} is outside admitted body recipes")
            need(pc <= ret_start, "body recipe crosses the shared return region")
        need(initialized == allowed, f"{name}: carry claims are not established by native initialization")
        ret = bypc[ret_start]
        expect(ret, "mov_reg", rd=0)
        reg_read(ret.rm)
        expect(bypc[ret_start + 4], "movz", rd=1, imm=0, shift=0)
        expect(bypc[ret_start + 8], "b", target=epilogue)
        expect(bypc[overflow], "movz", rd=0, imm=0, shift=0)
        expect(bypc[overflow + 4], "movz", rd=1, imm=1, shift=0)
        expect(bypc[overflow + 8], "b", target=epilogue)
        for j, reg in enumerate(saved):
            expect(bypc[epilogue + 4 * j], "ldur", rd=reg, rn=29, imm=-8 * (j + 1))
        restore = epilogue + nsave * 4
        expect(bypc[restore], "add_imm", rd=31, rn=29, imm=0, flags=False)
        expect(bypc[restore + 4], "ldp", rd=29, rt2=30, rn=31, imm=16, mode="post")
        expect(bypc[restore + 8], "ret", rn=30)
        expect(bypc[abort], "brk", imm=0x51)
        need(type(f.get("calls")) is list, "call metadata is not a list")
        # Compare the rederived call graph; helper-free and all failure edges
        # were already checked from the final bytes above.
        need(f["calls"] == calls, f"{name}: declared calls disagree with actual native call sites")
        recognized_calls.extend(calls)
        for ins in code:
            if ins.op in ("b_cond", "b", "bl"):
                if ins.op == "bl":
                    target_name = "function:" + fn_by_start[ins.target]["name"]
                else:
                    label = {abort: "stack_abort", overflow: "overflow", epilogue: "epilogue"}.get(ins.target)
                    need(label is not None, "branch escaped canonical protection/return successors")
                    target_name = name + ":" + label
                native_sites[ins.pc] = {"kind": {"b_cond": "branch_cond19", "b": "branch26", "bl": "call26"}[ins.op],
                                        "value": ins.target - ins.pc, "target_rva": ins.target,
                                        "target": target_name, "pair": None}
        derived.append({"name": name, "start": start, "end": end, "bank": f["bank"],
                        "F": F, "K": K, "E": E, "B": B, "locals_bytes": sum(x["size"] for x in locals_),
                        "calls": calls, "instructions": len(code)})

    # Every admitted branch is part of a recognized protection/return recipe.
    # Re-derive immediate sites, allowing no metadata proposal to alter opcode,
    # operand, anchor, instruction boundary, or target authority.
    for cell, (_, _, target) in cell_info.items():
        native_sites[cell] = {"kind": "rel32", "value": target - cell, "target_rva": target,
                             "target": "function:" + fn_by_start[target]["name"], "pair": None}
    _check_fixups(manifest.get("fixups"), native_sites, bypc, image)
    return {"accepted": True, "reasons": [], "entry": image.entry,
            "functions": derived, "tables": len(tables), "instructions": len(allcode),
            "calls": len(recognized_calls), "image_bytes": len(elf),
            "coverage": ["closed ELF load map", "final A64 operand decoding", "guarded F/E separation",
                         "fixed-bank/FP/LR/x28 discipline", "initialized local cells", "checked unsigned add",
                         "finite direct/CodeRef call contracts", "same-cell signed rel32 constructor"],
            "limitations": ["experimental Python checker; no machine-checked proof",
                            "static constant-index CodeRefs only; no dynamic indices/heap/credited entries",
                            "internal ABI fixture, not a Linux process entry",
                            "interpreter and checker share this decoder"]}


def _check_fixups(fixups: Any, sites: dict, bypc: dict, image: Image) -> None:
    need(type(fixups) is list, "fixups are not a list")
    masks = {"frame_F_lo16": 0x001fffe0, "frame_F_hi16": 0x001fffe0,
             "headroom_E_lo16": 0x001fffe0, "headroom_E_hi16": 0x001fffe0,
             "branch_cond19": 0x00ffffe0, "branch26": 0x03ffffff, "call26": 0x03ffffff,
             "adrp21": 0x60ffffe0, "add_lo12": 0x003ffc00, "rel32": 0xffffffff}
    domains = {"branch_cond19": (True, 4, -(1 << 20), (1 << 20) - 4),
               "branch26": (True, 4, -(1 << 27), (1 << 27) - 4),
               "call26": (True, 4, -(1 << 27), (1 << 27) - 4),
               "adrp21": (True, 4096, -(1 << 32), (1 << 32) - 4096),
               "add_lo12": (False, 1, 0, 4095),
               "rel32": (True, 1, -(1 << 31), (1 << 31) - 1)}
    seen: set[int] = set()
    for proposal in fixups:
        need(type(proposal) is dict, "fixup is not an object")
        pc = integer(proposal.get("site_rva"), "fixup site")
        need(pc in sites and pc not in seen, "unrecognized, duplicate or overlapping fixup site")
        site, kind = sites[pc], proposal.get("kind")
        need(kind == site["kind"] and proposal.get("mask") == masks[kind], "fixup kind/mask changes opcode or operand bits")
        need(type(proposal.get("value")) is int and proposal.get("value") == site["value"], "fixup value disagrees with decoded final bytes")
        domain = domains.get(kind, (False, 1, 0, 65535))
        need(type(proposal.get("signed")) is bool and
             tuple(proposal.get(k) for k in ("signed", "scale", "min", "max")) == domain,
             "fixup signedness, scaling or representable range is invalid")
        need(domain[2] <= site["value"] <= domain[3] and site["value"] % domain[1] == 0,
             "actual final field is not representable by its declared fixup kind")
        need(proposal.get("target") == site["target"] and proposal.get("pair") == site["pair"],
             "fixup producer/consumer pair or symbolic target identity mismatch")
        if "target_rva" in site:
            need(proposal.get("target_rva") == site["target_rva"], "fixup target does not resolve to actual native address")
        section = "ro" if kind == "rel32" else "text"
        need(proposal.get("section") == section and proposal.get("offset") == pc - (PAGE if section == "text" else 0),
             "fixup file/text coordinate disagreement")
        seen.add(pc)
    need(seen == set(sites), "fixup list does not cover every admitted patch site")


def verify_image(elf: bytes, manifest: dict) -> dict:
    """Return a structured rejection instead of trusting malformed certificates."""
    try:
        return _verify(elf, manifest)
    except (Rejected, KeyError, TypeError, IndexError, struct.error, OverflowError) as error:
        return {"accepted": False, "reasons": [str(error) or type(error).__name__]}


def _condition(cond: int, n: bool, z: bool, c: bool, v: bool) -> bool:
    base = (z, c, n, v, c and not z, n == v, n == v and not z, True)[cond >> 1]
    return not base if cond & 1 and cond != 15 else base


def run_image(elf: bytes, manifest: dict, args: tuple[int, int] | list[int] = (0, 0),
              stack_extent: int = 1024 * 1024, *, load_bias: int = 0,
              step_limit: int = 1000000) -> dict:
    """Step actual decoded bytes under the explicitly admitted internal ABI.

    This is an independently written execution model, *not* an independent
    decoder oracle: it intentionally shares decode_word with verify_image.
    Memory is sparse and every stack read must follow a real initialized write.
    The trace records control/terminal events, with the last 64 instruction PCs.
    """
    verification = verify_image(elf, manifest)
    if not verification["accepted"]:
        return {"status": "rejected", "accepted": False, "reasons": verification["reasons"]}
    trace: list[dict] = []
<!-- PAYLOAD END -->
````
