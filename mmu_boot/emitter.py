"""One-forward-traversal direct emitter for the closed R6 MMU boot profile.

No checker, source evaluator, assembler, linker or subprocess is imported.
The supplied R4 native bytes are copied, not recompiled or declared safe here.
The independent checker must inspect their exact final placement and contents.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
import io
import re
import struct

FORMAT = 'veyra-mmu-boot-1'
PLATFORM = 'a53-qemu-9.2-mmu-nc'
TEXT, RO, DATA, TABLES = 0x40200000, 0x40201000, 0x40202000, 0x40203000
VECTOR, IMPORT, IMPORT_ENTRY = 0x40200800, 0x40200400, 0x40200618
STACK_LOW, STACK_TOP, FLOOR = 0x40300000, 0x40304000, 0x40300200
MAIR, TCR, SCTLR, RESET = 0x44, 0x80a03020, 0x30d80819, 0x00c50838
MAX = (1 << 64) - 1
MAX_SOURCE_UTF8_BYTES, MAX_SOURCE_LINES, MAX_SOURCE_LINE_CHARS = 1048576, 16384, 16384
UINT = re.compile(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)\Z', re.ASCII)
PROBES = {'none': (DATA, 0xd503201f),
          'text_write': (TEXT, 0xf900013f), 'ro_write': (RO, 0xf900013f),
          'table_write': (TABLES, 0xf900013f),
          'data_exec': (DATA + 0xf00, 0xd61f0120),
          'ro_exec': (RO + 0xf00, 0xd61f0120),
          'unmapped_read': (STACK_TOP, 0xf940012a)}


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


def _cmp(left, right):
    return 0xeb00001f | right << 16 | left << 5


def _ro_bytes():
    data = bytearray(4096)
    for i, name in enumerate(('RETURN', 'PLATFORM', 'EXCEPTION')):
        message = ('VEYRA-R6 ' + name + '\n\0').encode('ascii')
        data[i*32:i*32+len(message)] = message
        struct.pack_into('<QQ', data, 128+16*i, 0x20026, i)
    return bytes(data)


def _data_bytes(n, k, mask):
    data = bytearray(4096)
    struct.pack_into('<QQ', data, 0, 1, 0)
    for j in range(n):
        header = 16 + 16*n + j*(16+k)
        struct.pack_into('<QQ', data, header, (mask >> (n-1-j)) & 1, 0)
        data[header+16:header+16+k] = bytes((j*37+t*13+0x40) & 255 for t in range(k))
    for i in range(n):
        full = (mask >> i) & 1
        pointer = DATA + 32 + 16*n + (n-1-i)*(16+k) if full else 0xdeadbeefcafebabe
        struct.pack_into('<QQ', data, 16+16*i, full, pointer)
    struct.pack_into('<II', data, 0xf00, 0xd503201f, 0xd4200aa0)  # NOP; BRK #0x55
    return bytes(data)


def _table_bytes():
    data = bytearray(12288)
    struct.pack_into('<Q', data, 8, (TABLES+4096) | 3)
    struct.pack_into('<Q', data, 4096+8, (TABLES+8192) | 3)
    rx, ro, rw = 0x0040000000000783, 0x0060000000000783, 0x0060000000000703
    leaves = {TEXT:rx, RO:ro, DATA:rw, TABLES:ro, TABLES+4096:ro, TABLES+8192:ro}
    leaves.update({page:rw for page in range(STACK_LOW, STACK_TOP, 4096)})
    for page, flags in leaves.items():
        struct.pack_into('<Q', data, 8192+8*((page >> 12) & 511), page | flags)
    return bytes(data)


def _elf(text, data):
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    header = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 183, 1, TEXT, 64, 0,
                         0, 64, 56, 4, 0, 0, 0)
    records = ((4096,TEXT,4096,5), (8192,RO,4096,4),
               (12288,DATA,4096,6), (16384,TABLES,12288,4))
    for offset, address, size, flags in records:
        header += struct.pack('<IIQQQQQQ', 1, flags, offset, address, address, size, size, 4096)
    return header.ljust(4096, b'\0') + bytes(text) + _ro_bytes() + data + _table_bytes()


class _Source:
    def __init__(self, source, stats):
        if type(source) is not str:
            raise TypeError('source must be an exact str')
        self.stream, self.stats = io.StringIO(source), stats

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
            if tokens:
                self.stats['statements'] += 1
                self.stats['tokens_consumed'] += len(tokens)
                self.stats['max_transient_source_tokens'] = max(
                    self.stats['max_transient_source_tokens'], len(tokens))
                yield line, tokens
        self.stats['source_sha256'] = digest.hexdigest()


class _Emitter:
    def __init__(self, module_elf, module_manifest):
        if type(module_elf) is not bytes or len(module_elf) != 4776:
            raise CompileError('import must be the closed 4776-byte native R4 module')
        if type(module_manifest) is not dict:
            raise CompileError('module manifest must be an object')
        self.imported = module_elf[4096:4776]
        self.module_manifest = deepcopy(module_manifest)
        self.text, self.labels, self.fixups = bytearray(), {}, []
        self.header, self.operations = {}, []
        self.phase, self.line = 0, 0
        self.stats = {
            'source_stream_iterations':0, 'source_body_entries':0,
            'source_operations_emitted':0, 'source_lines':0, 'source_line_visits':{},
            'source_utf8_bytes':0, 'statements':0, 'tokens_consumed':0,
            'max_transient_source_tokens':0, 'native_instructions_committed':0,
            'native_bytes_committed':0, 'fixup_count':0, 'patch_writes':0,
            'imported_native_bytes':680, 'imported_native_instructions':170,
            'emission_window_operations':1,
            'declared_architecture':{
                'source_body_replays':0, 'module_source_replays':0, 'source_seek_calls':0,
                'finalizer_source_reads':0, 'retained_body_ast_nodes':0,
                'retained_source_body_text_bytes':0, 'optimizer_passes':0,
                'external_subprocess_invocations':0}}

    def fail(self, message):
        raise CompileError(f'line {self.line}: {message}')

    def number(self, token, maximum=MAX):
        if not UINT.fullmatch(token):
            self.fail('expected unsigned decimal/hex literal')
        try:
            value = int(token, 16 if token.lower().startswith('0x') else 10)
        except ValueError:
            self.fail('literal exceeds parser budget')
        if value > maximum:
            self.fail('literal exceeds admitted bound')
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
        if value >> (16*chunks):
            self.fail('constant exceeds selected fixed-width materialization')
        for half in range(chunks):
            self.emit(_wide(reg, (value >> (16*half)) & 65535, half, half != 0))

    def branch(self, label, cond=None, call=False):
        if cond is not None:
            pc, kind = self.emit(0x54000000 | cond), 'branch19'
            mask, low, high = 0x00ffffe0, -1048576, 1048572
        else:
            pc = self.emit(0x94000000 if call else 0x14000000)
            kind = 'call26' if call else 'branch26'
            mask, low, high = 0x03ffffff, -134217728, 134217724
        self.fixups.append(dict(kind=kind, section='text', offset=pc-TEXT,
                                site_va=pc, target=label, target_va=None, mask=mask,
                                signed=True, scale=4, min=low, max=high, value=None))

    def bootstrap(self):
        self.label('entry')
        self.emit(0xd5034fdf)
        self.emit(0xd5384249)
        self.emit(_imm(31,9,4,sub=True,flags=True))
        self.branch('report_platform',cond=1)
        self.emit(0xd50041bf)
        self.emit(0xd5381009)
        self.constant(10,RESET)
        self.emit(_cmp(9,10))
        self.branch('report_platform',cond=1)
        self.constant(9,VECTOR)
        self.emit(0xd518c009)
        self.emit(0xd5033fdf)
        self.emit(0xd518105f)
        self.emit(0xd5033fdf)
        self.constant(9,FLOOR+self.header['stack_extent'])
        self.emit(_imm(31,9,0))
        self.constant(28,FLOOR)
        self.emit(_wide(29,0))

    def enable(self):
        self.constant(9,MAIR,chunks=4)
        self.emit(0xd518a209)
        self.constant(9,TCR,chunks=4)
        self.emit(0xd5182049)
        self.constant(9,TABLES,chunks=4)
        self.emit(0xd5182009)
        self.emit(0xd518203f)
        for word in (0xd5033fdf,0xd5033f9f,0xd508871f,0xd508751f,0xd5033f9f,0xd5033fdf):
            self.emit(word)
        self.constant(9,SCTLR,chunks=4)
        self.label('enable_write')
        self.emit(0xd5181009)
        self.emit(0xd5033fdf)
        self.label('after_enable')
        for word in (0xd5381013,0xd538a214,0xd5382055,0xd5382016,0xd5382037):
            self.emit(word)
        self.label('mmu_live')
        self.label('probe')
        address, operation = PROBES[self.header['probe']]
        self.constant(9,address)
        self.label('probe_op')
        self.emit(operation)
        self.emit(0xd503201f)

    def call(self):
        self.label('arguments')
        self.constant(0,DATA)
        for reg,key in ((1,'index'),(2,'offset'),(3,'delta')):
            self.constant(reg,self.header[key],chunks=4)
        self.label('call_import')
        self.branch('import_caller',call=True)
        self.label('after_call')
        for dst,src in ((20,0),(21,1),(22,2)):
            self.emit(_mov(dst,src))
        self.emit(_imm(23,31,0))
        for dst,src in ((24,28),(25,29),(26,30)):
            self.emit(_mov(dst,src))
        self.branch('report_return')

    def report(self, name, status):
        self.label('report_'+name)
        self.emit(_wide(0,4))
        self.constant(1,RO+32*status)
        self.emit(0xd45e0000)
        self.emit(_wide(0,0x18))
        self.constant(1,RO+128+16*status)
        self.emit(0xd45e0000)
        self.branch('park')

    def reports(self):
        self.report('return',0)
        self.report('platform',1)
        self.label('exception')
        for word in (0xd5385218,0xd5384039,0xd538601a):
            self.emit(word)
        self.emit(_imm(27,31,0))
        self.report('exception',2)
        self.label('park')
        self.emit(0xd503207f)
        self.branch('park')
        self.label('code_end')

    def accept(self, line, tokens):
        self.line = line
        p = self.phase
        if p == 0:
            if tokens != ['veyra-mmu-boot','1']: self.fail('expected source format')
        elif p == 1:
            if tokens != ['platform',PLATFORM]: self.fail('expected pinned platform')
        elif p == 2:
            if (len(tokens) != 10 or tokens[:3] != ['import','module','slots']
                    or tokens[4] != 'bytes' or tokens[6] != 'owner_ceiling' or tokens[8] != 'ceiling'):
                self.fail('expected complete module interface')
            n,k,child,b = (self.number(tokens[i]) for i in (3,5,7,9))
            if not (1 <= n <= 8 and 16 <= k <= 256 and k%16 == 0
                    and 128 <= child <= 1048576 and child%16 == 0
                    and 48+child <= b <= 16777216 and b%16 == 0):
                self.fail('module interface outside admitted bounds')
            self.header.update(N=n,K=k,owner_B=child,B=b)
            for key in ('N','K','owner_B','B'):
                if type(self.module_manifest.get(key)) is not int or self.module_manifest[key] != self.header[key]:
                    self.fail('supplied module interface differs from source import')
        elif p == 3:
            if len(tokens) != 3 or tokens[:2] != ['arena','mask']: self.fail('expected arena mask')
            self.header['mask'] = self.number(tokens[2],(1 << self.header['N'])-1)
        elif p == 4:
            if len(tokens) != 7 or tokens[:2] != ['arguments','index'] or tokens[3] != 'offset' or tokens[5] != 'delta':
                self.fail('expected index/offset/delta arguments')
            for key,i in (('index',2),('offset',4),('delta',6)):
                self.header[key] = self.number(tokens[i])
        elif p == 5:
            if len(tokens) != 2 or tokens[0] != 'stack_extent': self.fail('expected stack extent')
            extent = self.number(tokens[1],15872)
            if extent%16: self.fail('stack extent must be sixteen-byte aligned')
            self.header['stack_extent'] = extent
        elif p == 6:
            if len(tokens) != 2 or tokens[0] != 'probe' or tokens[1] not in PROBES:
                self.fail('expected admitted probe')
            self.header['probe'] = tokens[1]
        elif p == 7:
            if tokens != ['fn','boot']: self.fail('expected boot body')
            self.stats['source_body_entries'] += 1
            self.bootstrap()
        elif p == 8:
            if tokens != ['enable_mmu']: self.fail('expected enable_mmu')
            self.enable()
        elif p == 9:
            if tokens != ['call','module']: self.fail('expected module call')
            self.call()
        elif p == 10:
            if tokens != ['report']: self.fail('expected report')
            self.reports()
        elif p == 11:
            if tokens != ['end']: self.fail('expected routine closure')
        else:
            self.fail('unexpected statement after closure')
        if p in (8,9,10):
            self.stats['source_operations_emitted'] += 1
            self.operations.append({'line':line,'op':tokens[0],'arguments':tokens[1:]})
        self.phase += 1

    def finalize(self):
        if self.phase != 12: self.fail('incomplete source')
        if self.pc != TEXT+115*4: self.fail('bootstrap recipe extent mismatch')
        while self.pc < IMPORT: self.emit(0xd503201f)
        self.label('import_start')
        self.labels['import_caller'] = IMPORT_ENTRY
        self.text.extend(self.imported)
        while self.pc < VECTOR: self.emit(0xd503201f)
        self.label('vector_base')
        for _ in range(16):
            self.branch('exception')
            for _ in range(31): self.emit(0xd503201f)
        for f in self.fixups:
            target = self.labels[f['target']]
            value = target-f['site_va']
            if not f['min'] <= value <= f['max'] or value%4:
                self.fail('branch fixup range/alignment failure')
            field = ((value//4) & (0x7ffff if f['kind'] == 'branch19' else 0x3ffffff))
            if f['kind'] == 'branch19': field <<= 5
            old = struct.unpack_from('<I',self.text,f['offset'])[0]
            struct.pack_into('<I',self.text,f['offset'],(old & ~f['mask']) | (field & f['mask']))
            f.update(target_va=target,value=value)
            self.stats['patch_writes'] += 1
        self.stats['fixup_count'] = len(self.fixups)
        h = self.header
        manifest = dict(format=FORMAT,platform=PLATFORM,**h,
            entry=TEXT,text_address=TEXT,text_offset=4096,text_size=4096,
            ro_address=RO,ro_offset=8192,ro_size=4096,data_address=DATA,data_offset=12288,data_size=4096,
            tables_address=TABLES,tables_offset=16384,tables_size=12288,
            stack_low=STACK_LOW,stack_top=STACK_TOP,stack_floor=FLOOR,
            initial_sp=FLOOR+h['stack_extent'],vector_base=VECTOR,vector_size=2048,
            import_address=IMPORT,import_size=680,import_entry=IMPORT_ENTRY,
            arena_base=DATA,arena_size=16+16*h['N']+h['N']*(16+h['K']),
            mair=MAIR,tcr=TCR,ttbr0=TABLES,ttbr1=0,sctlr=SCTLR,reset_sctlr=RESET,
            module_manifest=self.module_manifest,labels=dict(self.labels),fixups=self.fixups,
            operations=self.operations,stats=deepcopy(self.stats))
        elf = _elf(self.text,_data_bytes(h['N'],h['K'],h['mask']))
        return Artifact(elf,manifest,deepcopy(self.stats))


def compile_source(text, module_elf, module_manifest):
    emitter = _Emitter(module_elf,module_manifest)
    for line,tokens in _Source(text,emitter.stats):
        emitter.accept(line,tokens)
    return emitter.finalize()
