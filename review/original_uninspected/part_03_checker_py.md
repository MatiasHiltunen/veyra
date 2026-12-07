# ORIGINAL snapshot: spike/checker.py

Part 03; payload lines 588–769. These are original bytes, not revised code or review conclusions.

Source byte length: 43110; source SHA-256: `98c56004d9e00249d553598f1bcd1810de090e092bf4567ee104c7ef91f64f71`.

Payload encoding: utf-8; payload bytes in this part: 10137; payload SHA-256: `87f7883f25cdaebc7b2a06b8c4d8febbb65e4e15a6abf03328fe70fde1fdc6c0`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
    recent: list[int] = []
    steps = 0
    writes = 0
    try:
        need(isinstance(args, (tuple, list)) and len(args) == 2, "exactly two u64 arguments are required")
        for arg in args:
            integer(arg, "argument")
        integer(stack_extent, "stack extent", 0, 16 * MAX_FRAME)
        need(stack_extent % 16 == 0, "stack extent must preserve incoming SP alignment")
        integer(load_bias, "load bias", 0, (1 << 47) - MAX_IMAGE)
        need(load_bias % PAGE == 0, "load bias must be page-aligned")
        integer(step_limit, "step limit", 1, 10000000)
        image = parse_elf(elf)
        floor = 0x10000000000
        top = floor + stack_extent
        need(load_bias + max(s.end for s in image.segments) <= floor or load_bias >= top,
             "synthetic image and stack mappings overlap")
        sentinel = 0xfffffffffffffff0
        regs = [0x1000 + i for i in range(31)]
        regs[0], regs[1], regs[28], regs[29], regs[30] = args[0], args[1], floor, 0x2929292929292929, sentinel
        original = list(regs)
        sp, pc = top, image.entry + load_bias
        memory: dict[int, int] = {}
        n = z = c = v = False
        pending: list[dict] = []

        def read_reg(reg: int, sp_ok: bool = False) -> int:
            return (sp if sp_ok else 0) if reg == 31 else regs[reg]

        def write_reg(reg: int, value: int, sp_ok: bool = False) -> None:
            nonlocal sp
            value &= U64
            if reg == 31:
                if sp_ok:
                    sp = value
            else:
                regs[reg] = value

        def memory_read(address: int, size: int) -> int:
            need(0 <= address <= U64 and address + size <= U64, "load address overflow")
            if floor <= address and address + size <= top:
                need(address % size == 0, "unaligned stack load")
                need(all(address + j in memory for j in range(size)), "actual uninitialized stack load")
                return int.from_bytes(bytes(memory[address + j] for j in range(size)), "little")
            raw = image.at(address - load_bias, size, 4)
            return int.from_bytes(raw, "little")

        def memory_write(address: int, value: int, size: int) -> None:
            nonlocal writes
            need(floor <= address and address + size <= top, "actual stack write outside floor/top")
            need(address % size == 0, "unaligned stack write")
            for j, byte in enumerate((value & ((1 << (size * 8)) - 1)).to_bytes(size, "little")):
                memory[address + j] = byte
            writes += 1

        def arithmetic(a: int, b: int, subtract: bool, update: bool) -> int:
            nonlocal n, z, c, v
            raw = a - b if subtract else a + b
            result = raw & U64
            if update:
                n, z = bool(result >> 63), result == 0
                c = a >= b if subtract else raw > U64
                v = bool(((a ^ b) & (a ^ result) if subtract else ~(a ^ b) & (a ^ result)) & (1 << 63))
            return result

        while steps < step_limit:
            if pc == sentinel:
                need(not pending, "return escaped with an unclosed call stack")
                need(sp == top and regs[28:31] == original[28:31] and regs[19:27] == original[19:27],
                     "actual return violated SP/floor/FP/LR/bank preservation")
                need(regs[1] in (0, 1) and (regs[1] == 0 or regs[0] == 0), "actual result/failure contract violation")
                status = "overflow" if regs[1] else "ok"
                trace.append({"event": "return", "status": status, "result": regs[0], "sp": sp, "x28": regs[28]})
                return {"status": status, "accepted": True, "result": regs[0], "failure_code": regs[1],
                        "steps": steps, "stack_writes": writes, "sp": sp, "x28": regs[28],
                        "trace": trace, "recent_pcs": recent, "decoder_shared_with_checker": True}
            need(pc % 4 == 0, "execution branched into an instruction interior")
            instruction_bytes = image.at(pc - load_bias, 4, 5)
            ins = decode_word(struct.unpack("<I", instruction_bytes)[0], pc)
            steps += 1
            recent.append(pc)
            if len(recent) > 64:
                recent.pop(0)
            next_pc = pc + 4
            if ins.op == "movz":
                write_reg(ins.rd, ins.imm << ins.shift)
            elif ins.op == "movk":
                old = read_reg(ins.rd)
                write_reg(ins.rd, (old & ~(65535 << ins.shift)) | (ins.imm << ins.shift))
            elif ins.op == "mov_reg":
                write_reg(ins.rd, read_reg(ins.rm))
            elif ins.op in ("add_imm", "sub_imm", "add_reg", "sub_reg", "add_ext", "sub_ext"):
                is_imm = ins.op.endswith("_imm")
                extended = ins.op.endswith("_ext")
                a = read_reg(ins.rn, is_imm or extended)
                b = ins.imm if is_imm else (read_reg(ins.rm) << ins.shift) & U64
                result = arithmetic(a, b, ins.op.startswith("sub"), ins.flags)
                write_reg(ins.rd, result, (is_imm or extended) and not ins.flags)
            elif ins.op in ("stp", "ldp"):
                base = read_reg(ins.rn, True)
                address = base if ins.mode == "post" else base + ins.imm
                if ins.op == "stp":
                    memory_write(address, read_reg(ins.rd), 8)
                    memory_write(address + 8, read_reg(ins.rt2), 8)
                else:
                    first, second = memory_read(address, 8), memory_read(address + 8, 8)
                    write_reg(ins.rd, first)
                    write_reg(ins.rt2, second)
                if ins.mode in ("pre", "post"):
                    write_reg(ins.rn, base + ins.imm, True)
            elif ins.op in ("stur", "ldur", "str", "ldr", "ldrsw"):
                address = read_reg(ins.rn, True) + ins.imm
                if ins.op in ("stur", "str"):
                    memory_write(address, read_reg(ins.rd), 8)
                else:
                    value = memory_read(address, 4 if ins.op == "ldrsw" else 8)
                    write_reg(ins.rd, sign(value, 32) if ins.op == "ldrsw" else value)
            elif ins.op == "b_cond":
                if _condition(ins.cond, n, z, c, v):
                    next_pc = ins.target
                    trace.append({"event": "branch", "pc": pc, "target": next_pc, "cond": ins.cond,
                                  "sp": sp, "x28": regs[28]})
            elif ins.op in ("cbz", "cbnz"):
                if (read_reg(ins.rd) == 0) == (ins.op == "cbz"):
                    next_pc = ins.target
            elif ins.op == "b":
                next_pc = ins.target
            elif ins.op in ("bl", "blr"):
                next_pc = ins.target if ins.op == "bl" else read_reg(ins.rn)
                pending.append({"return": pc + 4, "sp": sp, "floor": regs[28], "fp": regs[29],
                                "bank": list(regs[19:27])})
                regs[30] = pc + 4
                trace.append({"event": "call", "pc": pc, "target": next_pc, "sp": sp, "x28": regs[28],
                              "depth": len(pending)})
            elif ins.op == "ret":
                next_pc = read_reg(ins.rn)
                if pending:
                    expected = pending.pop()
                    need(next_pc == expected["return"] and sp == expected["sp"] and regs[28] == expected["floor"]
                         and regs[29] == expected["fp"] and regs[19:27] == expected["bank"],
                         "actual nested return violated admitted caller continuation")
                    need(regs[1] in (0, 1) and (regs[1] == 0 or regs[0] == 0), "callee result/failure contract violation")
                    trace.append({"event": "callee_return", "pc": pc, "target": next_pc, "sp": sp,
                                  "failure_code": regs[1], "depth": len(pending)})
            elif ins.op in ("adr", "adrp"):
                write_reg(ins.rd, ins.target)
            elif ins.op == "brk":
                trace.append({"event": "terminal_brk", "pc": pc, "immediate": ins.imm, "sp": sp,
                              "x28": regs[28], "depth": len(pending)})
                return {"status": "stack_abort" if ins.imm == 0x51 else "brk", "accepted": True,
                        "result": None, "failure_code": ins.imm, "steps": steps, "stack_writes": writes,
                        "sp": sp, "x28": regs[28], "trace": trace, "recent_pcs": recent,
                        "decoder_shared_with_checker": True}
            elif ins.op != "nop":
                raise Rejected(f"interpreter lacks semantics for {ins.op}")
            need(regs[28] == floor, "actual instruction changed the trusted floor")
            pc = next_pc
        raise Rejected("execution step limit reached")
    except (Rejected, KeyError, TypeError, IndexError, struct.error, OverflowError) as error:
        return {"status": "execution_error", "accepted": True, "reasons": [str(error)],
                "steps": steps, "stack_writes": writes, "trace": trace, "recent_pcs": recent}


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--arg0", type=lambda x: int(x, 0), default=0)
    parser.add_argument("--arg1", type=lambda x: int(x, 0), default=0)
    parser.add_argument("--stack-extent", type=lambda x: int(x, 0), default=MAX_FRAME)
    parser.add_argument("--load-bias", type=lambda x: int(x, 0), default=0)
    args = parser.parse_args()
    elf, manifest = args.elf.read_bytes(), json.loads(args.manifest.read_text())
    result = run_image(elf, manifest, (args.arg0, args.arg1), args.stack_extent, load_bias=args.load_bias) if args.run else verify_image(elf, manifest)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result.get("accepted") and result.get("status") != "execution_error" else 1)


if __name__ == "__main__":
    main()
<!-- PAYLOAD END -->
````
