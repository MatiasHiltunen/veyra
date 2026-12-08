"""Forward-only scalar boot emitter, with no verifier or assembler dependency.

Only declared frame/branch fields are patched after commitment. The input string
API, output native bytes, fixups and diagnostic records are disclosed retained
state. The diagnostic records are never read back to produce native code.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import re
import struct

FORMAT = 'veyra-boot-spike-1'
PLATFORM = 'a53-qemu-9.2-pre-mmu'
TEXT = 0x40200000
RO = TEXT + 4096
VECTOR = TEXT + 2048
FLOOR = 0x40300200
STACK_LOW = 0x40300000
STACK_TOP = 0x40304000
MAX_SOURCE_UTF8_BYTES = 1 << 20
MAX_SOURCE_LINES = 16384
MAX_SOURCE_LINE_CHARS = 16384
U64 = (1 << 64) - 1
UINT = re.compile(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)\Z', re.ASCII)


class CompileError(ValueError):
    pass


@dataclass(frozen=True)
class Artifact:
    elf: bytes
    manifest: dict
    stats: dict


def _wide(reg, value, half=0, keep=False):
    if not 0 <= reg < 31 or not 0 <= value <= 65535 or not 0 <= half < 4:
        raise CompileError('move-wide operand outside encoding')
    return (0xf2800000 if keep else 0xd2800000) | half << 21 | value << 5 | reg


def _mov(dst, src):
    return 0xaa0003e0 | src << 16 | dst


def _imm(dst, src, value, *, sub=False, flags=False):
    if not 0 <= value < 4096:
        raise CompileError('arithmetic immediate outside encoding')
    return 0x91000000 | int(sub) << 30 | int(flags) << 29 | value << 10 | src << 5 | dst


def _reg(dst, left, right, *, sub=False, flags=False, sp=False):
    return ((0x8b206000 if sp else 0x8b000000) | int(sub) << 30
            | int(flags) << 29 | right << 16 | left << 5 | dst)


def _ro_bytes():
    labels = ('OK', 'OVERFLOW', 'STACK', 'PLATFORM', 'EXCEPTION')
    strings = b''.join(('VEYRA-R5 ' + name + '\n\0').encode('ascii').ljust(32, b'\0')
                       for name in labels)
    exits = b''.join(struct.pack('<QQ', 0x20026, status) for status in range(5))
    return strings + exits + bytes(16)


def _elf(text):
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    header = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 183, 1, TEXT, 64, 0,
                         0, 64, 56, 2, 0, 0, 0)
    rx = struct.pack('<IIQQQQQQ', 1, 5, 4096, TEXT, TEXT, 4096, 4096, 4096)
    ro = struct.pack('<IIQQQQQQ', 1, 4, 8192, RO, RO, 256, 256, 4096)
    return (header + rx + ro).ljust(4096, b'\0') + bytes(text) + _ro_bytes()


class _Source:
    def __init__(self, source, stats):
        if type(source) is not str:
            raise TypeError('source must be an exact str')
        self.stream = io.StringIO(source)
        self.stats = stats

    def __iter__(self):
        self.stats['source_stream_iterations'] += 1
        digest = hashlib.sha256()
        for line, raw in enumerate(self.stream, 1):
            encoded = raw.encode('utf-8')
            digest.update(encoded)
            self.stats['source_lines'] += 1
            self.stats['source_utf8_bytes'] += len(encoded)
            visits = self.stats['source_line_visits']
            visits[str(line)] = visits.get(str(line), 0) + 1
            if self.stats['source_utf8_bytes'] > MAX_SOURCE_UTF8_BYTES:
                raise CompileError('source UTF-8 byte budget exceeded')
            if self.stats['source_lines'] > MAX_SOURCE_LINES:
                raise CompileError('source physical-line budget exceeded')
            if len(raw) > MAX_SOURCE_LINE_CHARS:
                raise CompileError('source line character budget exceeded')
            tokens = raw.partition('#')[0].split()
            if not tokens:
                continue
            self.stats['statements'] += 1
            self.stats['tokens_consumed'] += len(tokens)
            self.stats['max_transient_source_tokens'] = max(
                self.stats['max_transient_source_tokens'], len(tokens))
            yield line, tokens
        self.stats['source_sha256'] = digest.hexdigest()


class _Emitter:
    def __init__(self):
        self.text = bytearray()
        self.labels = {}
        self.fixups = []
        self.fields = {}
        self.header = {}
        self.operations = []
        self.phase = 0
        self.line = 0
        self.F = None
        self.stats = {
            'source_stream_iterations': 0, 'source_body_entries': 0,
            'source_operations_emitted': 0, 'source_lines': 0,
            'source_line_visits': {}, 'source_utf8_bytes': 0,
            'statements': 0, 'tokens_consumed': 0, 'max_transient_source_tokens': 0,
            'native_instructions_committed': 0, 'native_bytes_committed': 0,
            'fixup_count': 0, 'patch_writes': 0, 'emission_window_operations': 1,
            'declared_architecture': {
                'source_body_replays': 0, 'source_seek_calls': 0,
                'finalizer_source_reads': 0, 'retained_body_ast_nodes': 0,
                'retained_source_body_text_bytes': 0, 'optimizer_passes': 0,
                'external_subprocess_invocations': 0,
            },
        }

    def fail(self, text):
        raise CompileError(f'line {self.line}: {text}')

    def number(self, token, maximum=U64):
        if not UINT.fullmatch(token):
            self.fail('expected unsigned decimal or hexadecimal literal')
        try:
            value = int(token, 16 if token.lower().startswith('0x') else 10)
        except ValueError:
            self.fail('literal exceeds parser budget')
        if value > maximum:
            self.fail('literal outside admitted range')
        return value

    @property
    def pc(self):
        return TEXT + len(self.text)

    def label(self, name):
        if name in self.labels:
            self.fail('duplicate native label')
        self.labels[name] = self.pc

    def emit(self, word):
        if len(self.text) >= 4096:
            self.fail('closed text page exceeded')
        pc = self.pc
        self.text.extend(struct.pack('<I', word))
        self.stats['native_instructions_committed'] += 1
        self.stats['native_bytes_committed'] += 4
        return pc

    def constant(self, reg, value, chunks=2):
        if value >> (16 * chunks):
            self.fail('constant does not fit the selected fixed-width recipe')
        for half in range(chunks):
            self.emit(_wide(reg, (value >> (16 * half)) & 65535, half, half != 0))

    def fix(self, kind, pc, target):
        if kind.startswith('frame_F_'):
            spec = (0x001fffe0, False, 1, 0, 65535)
        elif kind == 'bcond19':
            spec = (0x00ffffe0, True, 4, -1048576, 1048572)
        elif kind in ('branch26', 'call26'):
            spec = (0x03ffffff, True, 4, -134217728, 134217724)
        else:
            self.fail('unknown fixup kind')
        mask, signed, scale, low, high = spec
        if self.fields.get(pc, 0) & mask:
            self.fail('overlapping fixup fields')
        self.fields[pc] = self.fields.get(pc, 0) | mask
        self.fixups.append(dict(kind=kind, offset=pc-TEXT, site_va=pc, target=target,
                                target_va=None, mask=mask, signed=signed, scale=scale,
                                min=low, max=high, value=None))

    def branch(self, label, cond=None, call=False):
        if cond is not None:
            pc = self.emit(0x54000000 | cond)
            self.fix('bcond19', pc, label)
        else:
            pc = self.emit(0x94000000 if call else 0x14000000)
            self.fix('call26' if call else 'branch26', pc, label)

    def bootstrap(self):
        h = self.header
        self.label('entry')
        self.emit(0xd5034fdf)  # MSR DAIFSet,#15
        self.emit(0xd5384249)  # MRS x9,CurrentEL
        self.emit(_imm(31, 9, 4, sub=True, flags=True))
        self.branch('report_platform', cond=1)
        self.emit(0xd50041bf)  # MSR SPSel,#1
        self.emit(0xd5381009)  # MRS x9,SCTLR_EL1
        self.constant(10, 0x00c50838)
        self.emit(_reg(31, 9, 10, sub=True, flags=True))
        self.branch('report_platform', cond=1)
        self.constant(9, VECTOR)
        self.emit(0xd518c009)  # MSR VBAR_EL1,x9
        self.emit(0xd5033fdf)  # ISB
        self.emit(0xd518105f)  # MSR CPACR_EL1,xzr
        self.emit(0xd5033fdf)
        self.label('probe')
        self.emit(0xd4200000 | (0x52 << 5) if h['probe'] == 'sync_before_stack'
                  else 0xd503201f)
        self.constant(9, FLOOR + h['stack_extent'])
        self.emit(_imm(31, 9, 0))
        self.constant(28, FLOOR)
        self.emit(_wide(29, 0))
        self.constant(0, h['left'], chunks=4)
        self.constant(1, h['right'], chunks=4)
        self.label('call_main')
        self.branch('main', call=True)
        self.label('after_call')
        self.emit(_mov(20, 0))
        self.emit(_mov(21, 1))
        self.emit(_imm(23, 31, 0))
        self.emit(_mov(24, 28))
        self.emit(_mov(25, 29))
        self.emit(_imm(31, 21, 0, sub=True, flags=True))
        self.branch('report_overflow', cond=1)
        self.branch('report_ok')
        for status, name in enumerate(('ok', 'overflow', 'stack', 'platform', 'exception')):
            self.label('report_' + name)
            self.emit(_wide(0, 4))
            self.constant(1, RO + status * 32)
            self.emit(0xd45e0000)  # HLT#0xf000: SYS_WRITE0
            self.emit(_wide(0, 0x18))
            self.constant(1, RO + 160 + status * 16)
            self.emit(0xd45e0000)  # HLT#0xf000: A64 SYS_EXIT
            self.branch('park')
        self.label('park')
        self.emit(0xd503207f)  # WFI
        self.branch('park')

    def open_main(self):
        self.bootstrap()
        self.label('main')
        pc = self.emit(_wide(15, 0))
        self.fix('frame_F_lo16', pc, 'main.F')
        pc = self.emit(_wide(15, 0, 1, True))
        self.fix('frame_F_hi16', pc, 'main.F')
        self.emit(_reg(31, 31, 28, sub=True, flags=True, sp=True))
        self.branch('report_stack', cond=3)
        self.emit(_reg(16, 31, 28, sub=True, sp=True))
        self.emit(_reg(31, 16, 15, sub=True, flags=True))
        self.branch('report_stack', cond=3)
        self.emit(0xa9bf7bfd)  # STP x29,x30,[SP,#-16]!
        self.emit(_imm(29, 31, 0))
        self.emit(_imm(15, 15, 16, sub=True))
        self.emit(_reg(31, 31, 15, sub=True, sp=True))

    def accept(self, line, tokens):
        self.line = line
        p = self.phase
        if p == 0:
            if tokens != ['veyra-boot-spike', '1']: self.fail('expected version header')
        elif p == 1:
            if tokens != ['platform', PLATFORM]: self.fail('unsupported platform')
        elif p == 2:
            if len(tokens) != 3 or tokens[0] != 'inputs': self.fail('expected inputs header')
            self.header['left'] = self.number(tokens[1])
            self.header['right'] = self.number(tokens[2])
        elif p == 3:
            if len(tokens) != 2 or tokens[0] != 'stack_extent': self.fail('expected stack extent')
            value = self.number(tokens[1], STACK_TOP-FLOOR)
            if value % 16: self.fail('stack extent must be sixteen-byte aligned')
            self.header['stack_extent'] = value
        elif p == 4:
            if len(tokens) != 2 or tokens[0] != 'probe' or tokens[1] not in ('none', 'sync_before_stack'):
                self.fail('unsupported diagnostic probe')
            self.header['probe'] = tokens[1]
        elif p == 5:
            if len(tokens) != 5 or tokens[:4] != ['declare', 'main', 'bank0', 'ceiling']:
                self.fail('expected predeclared bank0 main ceiling')
            value = self.number(tokens[4], 1 << 20)
            if value < 16 or value % 16: self.fail('ceiling must be positive and sixteen-byte aligned')
            self.header['B'] = value
        elif p == 6:
            if tokens != ['fn', 'main']: self.fail('expected main body')
            self.stats['source_body_entries'] += 1
            self.open_main()
        elif p == 7:
            if len(tokens) != 3 or tokens[:2] != ['local', 'scratch']: self.fail('expected scratch declaration')
            value = self.number(tokens[2], 1024)
            if value % 16: self.fail('scratch must be sixteen-byte aligned')
            self.header['scratch'] = value
            self.F = 16 + value
        elif p == 8:
            if tokens != ['checked_add']: self.fail('expected checked_add')
            self.label('checked_add')
            self.emit(_reg(0, 0, 1, flags=True))
            self.branch('main_overflow', cond=2)
            self.emit(_wide(1, 0))
            self.branch('main_epilogue')
        elif p == 9:
            if tokens != ['return']: self.fail('expected return')
            self.label('main_overflow')
            self.emit(_wide(0, 0))
            self.emit(_wide(1, 1))
            self.label('main_epilogue')
            self.emit(_imm(31, 29, 0))
            self.emit(0xa8c17bfd)  # LDP x29,x30,[SP],#16
            self.emit(0xd65f03c0)  # RET x30
            self.label('code_end')
        elif p == 10:
            if tokens != ['end']: self.fail('expected routine closure')
            if self.F > self.header['B']: self.fail('actual frame exceeds public ceiling')
        else:
            self.fail('unexpected statement after routine closure')
        if p in (7, 8, 9):
            self.stats['source_operations_emitted'] += 1
            self.operations.append({'line': line, 'op': tokens[0], 'arguments': tokens[1:]})
        self.phase += 1

    def finalize(self):
        if self.phase != 11: self.fail('incomplete source')
        if self.pc != TEXT + 107 * 4: self.fail('internal recipe extent mismatch')
        while self.pc < VECTOR:
            self.emit(0xd503201f)
        self.label('vectors')
        for _ in range(16):
            self.branch('report_exception')
            for _ in range(31): self.emit(0xd503201f)
        self.label('text_end')
        for f in self.fixups:
            pc, kind = f['site_va'], f['kind']
            if kind.startswith('frame_F_'):
                shift = 16 if kind == 'frame_F_hi16' else 0
                value = (self.F >> shift) & 65535
                bits = value << 5
            else:
                target = self.labels[f['target']]
                f['target_va'] = target
                value = target - pc
                bits = ((value // 4) & (0x7ffff if kind == 'bcond19' else 0x3ffffff))
                if kind == 'bcond19': bits <<= 5
            if value < f['min'] or value > f['max'] or value % f['scale']:
                self.fail('fixup range/alignment failure')
            f['value'] = value
            offset = f['offset']
            old = struct.unpack_from('<I', self.text, offset)[0]
            new = (old & ~f['mask']) | (bits & f['mask'])
            if (old ^ new) & ~f['mask']: self.fail('fixup changed undeclared bits')
            struct.pack_into('<I', self.text, offset, new)
            self.stats['patch_writes'] += 1
        self.fixups.sort(key=lambda f: f['site_va'])
        self.stats['fixup_count'] = len(self.fixups)
        manifest = dict(format=FORMAT, platform=PLATFORM, **self.header, F=self.F,
                        entry=TEXT, text_address=TEXT, text_offset=4096, text_size=4096,
                        ro_address=RO, ro_offset=8192, ro_size=256,
                        stack_low=STACK_LOW, stack_top=STACK_TOP, stack_floor=FLOOR,
                        vector_base=VECTOR, vector_size=2048,
                        code_end=self.labels['code_end'], labels=dict(self.labels),
                        functions=[dict(name='main', start=self.labels['main'],
                                        end=self.labels['code_end'], F=self.F, B=self.header['B'],
                                        bank='bank0', entry_kind='guarded')],
                        fixups=self.fixups, operations=self.operations, stats=dict(self.stats))
        return Artifact(_elf(self.text), manifest, dict(self.stats))


def compile_source(text):
    emitter = _Emitter()
    for line, tokens in _Source(text, emitter.stats):
        emitter.accept(line, tokens)
    return emitter.finalize()
