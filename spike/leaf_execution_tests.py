"""Actual Unicorn execution at leaf16 headroom and call-composition boundaries.

These are correctness probes outside the frozen E=256 performance corpus.
Unicorn executes machine bytes, independently of the checker's step model.
The host stops at the verified terminal BRK instruction before delivering it.
"""
from __future__ import annotations

import struct
import unittest

import unicorn as uc
from unicorn import arm64_const as arm

from spike import checker, emitter


REGS = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)]
STACK = 0x4000000000
TOP = STACK + 0x180000
SENTINEL = 0x60000000


def leaf_source(k):
    return ("veyra-spike 1\n"
            f"declare main bank0 cleanup_credit {k} ceiling {k + 16} entry leaf16-v1\n"
            "fn main\ncarry a arg0\ncarry b arg1\nadd a a b\nreturn a\nend\n")


def execute(text, a, b, extent, bias=0x10000000, *, invalid_floor=False):
    art = emitter.compile_source(text)
    verdict = checker.verify_image(art.elf, art.manifest)
    if not verdict["accepted"]:
        raise AssertionError(verdict)
    machine = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    image = checker.parse_elf(art.elf)
    for segment in image.segments:
        size = (segment.memsz + 4095) & -4096
        machine.mem_map(bias + segment.vaddr, size, uc.UC_PROT_ALL)
        machine.mem_write(bias + segment.vaddr, art.elf[segment.offset:segment.offset + segment.filesz])
        machine.mem_protect(bias + segment.vaddr, size,
                            uc.UC_PROT_READ | (uc.UC_PROT_EXEC if segment.flags & 1 else 0))
    machine.mem_map(STACK, 0x200000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    machine.mem_map(SENTINEL, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    initial = [0x1111000000000000 + i * 0x01010101 for i in range(31)]
    initial[0], initial[1], initial[28], initial[30] = a, b, TOP + 16 if invalid_floor else TOP - extent, SENTINEL
    for reg, value in zip(REGS, initial):
        machine.reg_write(reg, value)
    machine.reg_write(arm.UC_ARM64_REG_SP, TOP)
    aborts = {bias + f["stack_abort"] for f in art.manifest["functions"]}
    result = {"terminal": None, "steps": 0, "minimum_sp": TOP, "memory": []}

    def code(current, address, size, _):
        if current.reg_read(REGS[28]) != initial[28]:
            raise AssertionError("continuous x28 invariant failed")
        sp = current.reg_read(arm.UC_ARM64_REG_SP)
        result["minimum_sp"] = min(result["minimum_sp"], sp)
        if address == SENTINEL:
            result["terminal"] = "return"
            current.emu_stop()
            return
        result["steps"] += 1
        word = struct.unpack("<I", bytes(current.mem_read(address, 4)))[0]
        if address in aborts:
            if word != 0xD4200A20:
                raise AssertionError("terminal instruction differs from verified BRK #0x51")
            result["terminal"] = "stack_abort"
            current.emu_stop()

    def memory(current, access, address, size, value, _):
        result["memory"].append((access, address, size))
        ro = image.segments[0]
        if (access == uc.UC_MEM_READ and bias + ro.vaddr <= address
                and address + size <= bias + ro.vaddr + ro.filesz):
            return  # Admitted immutable relative-CodeRef data.
        if not (STACK <= address and address + size <= TOP):
            raise AssertionError("actual memory access escaped the stack")

    machine.hook_add(uc.UC_HOOK_CODE, code)
    machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    machine.emu_start(bias + image.entry, 0, count=8192)
    if result["terminal"] is None:
        raise AssertionError("execution exceeded its terminal boundary")
    result["registers"] = [machine.reg_read(reg) for reg in REGS]
    result["sp"] = machine.reg_read(arm.UC_ARM64_REG_SP)
    result["initial"] = initial
    return result


class LeafExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if uc.__version__ != "2.1.4":
            raise RuntimeError("actual leaf execution requires pinned Unicorn 2.1.4")

    def test_headroom_encoding_boundaries_success_overflow_and_abort(self):
        for k in (0, 240, 65504, 65520, 65536, 1048576):
            for extent in (k, k + 16, k + 32):
                for a, b in ((3, 4), ((1 << 64) - 1, 1)):
                    for bias in (0x10000000, 0x21111000):
                        with self.subTest(K=k, extent=extent, a=a, bias=bias):
                            got = execute(leaf_source(k), a, b, extent, bias)
                            self.assertEqual(got["sp"], TOP)
                            self.assertEqual(got["registers"][19:], got["initial"][19:])
                            if extent < k + 16:
                                self.assertEqual(got["terminal"], "stack_abort")
                                self.assertEqual(got["memory"], [])
                                self.assertEqual(got["minimum_sp"], TOP)
                                self.assertEqual(got["steps"], 7 + int(k + 16 >= 65536))
                            else:
                                self.assertEqual(got["terminal"], "return")
                                self.assertEqual(got["registers"][:2], [7, 0] if a == 3 else [0, 1])
                                self.assertEqual(got["minimum_sp"], TOP - 16)
                                self.assertTrue(all(TOP - 16 <= address < address + size <= TOP
                                                    for _, address, size in got["memory"]))
                                for kind in (uc.UC_MEM_READ, uc.UC_MEM_WRITE):
                                    self.assertEqual(sum(size for access, _, size in got["memory"]
                                                         if access == kind), 16)

    def test_sp_below_floor_takes_first_guard_before_storing(self):
        for k in (0, 240, 65520, 1048576):
            with self.subTest(K=k):
                got = execute(leaf_source(k), 3, 4, 0, invalid_floor=True)
                self.assertEqual(got["terminal"], "stack_abort")
                self.assertEqual(got["steps"], 5 + int(k + 16 >= 65536))
                self.assertEqual(got["memory"], [])
                self.assertEqual(got["registers"][19:], got["initial"][19:])

    def test_actual_direct_and_relative_calls_into_selected_leaf(self):
        source = ("veyra-spike 1\n"
                  "declare main bank4 cleanup_credit 32 ceiling 128\n"
                  "declare leaf bank0 cleanup_credit 16 ceiling 32 entry leaf16-v1\n"
                  "table dispatch ceiling 32 = leaf\n"
                  "fn main\ncarry a arg0\ncarry b arg1\ncall a leaf a b\n"
                  "callref a dispatch 0 a b\nreturn a\nend\n"
                  "fn leaf\ncarry a arg0\ncarry b arg1\nadd a a b\nreturn a\nend\n")
        for a, b, expected in ((3, 4, [11, 0]), ((1 << 64) - 1, 1, [0, 1]),
                               ((1 << 64) - 5, 3, [0, 1])):
            got = execute(source, a, b, 128, bias=0x21111000)
            self.assertEqual(got["terminal"], "return")
            self.assertEqual(got["registers"][:2], expected)
            self.assertEqual(got["registers"][19:], got["initial"][19:])
            self.assertEqual(got["sp"], TOP)
            self.assertEqual(got["minimum_sp"], TOP - 64)
            self.assertTrue(all(TOP - 64 <= address < address + size <= TOP
                                for _, address, size in got["memory"] if address >= STACK))


if __name__ == "__main__":
    unittest.main()
