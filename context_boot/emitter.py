"""Streaming direct emitter for the closed R7 kernel context experiment.

No checker, evaluator, assembler, linker or subprocess is imported. The three
body operations commit their native instructions immediately; finalization
patches only declared branch fields. All other adapters are fixed profile code.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct

from mmu_boot.emitter import _Source, CompileError, UINT

TEXT, RO, DATA, TABLES = 0x40200000, 0x40202000, 0x40203000, 0x40204000
VECTOR = TEXT + 4096
EX_LOW, EX_TOP, EX_FLOOR = 0x40300000, 0x40304000, 0x40300200
TASK_LOW, TASK_TOP, TASK_FLOOR = 0x40304000, 0x40308000, 0x40304200
U64 = (1 << 64)-1
PROBES = ('none','stale','duplicate','bad_sp','bad_pc','bad_pstate','bad_floor')
READS = dict(currentel=0xd5384240,sctlr=0xd5381000,mair=0xd538a200,
             tcr=0xd5382040,ttbr0=0xd5382000,ttbr1=0xd5382020,
             sp_el0=0xd5384100,elr=0xd5384020,spsr=0xd5384000,
             esr=0xd5385200,far=0xd5386000,tpidr=0xd53bd040,tpidrro=0xd53bd060)
WRITES = dict(vbar=0xd518c000,cpacr=0xd5181040,sctlr=0xd5181000,
              mair=0xd518a200,tcr=0xd5182040,ttbr0=0xd5182000,ttbr1=0xd5182020,
              sp_el0=0xd5184100,elr=0xd5184020,spsr=0xd5184000,
              nzcv=0xd51b4200,tpidr=0xd51bd040,tpidrro=0xd51bd060)
RECORD = dict(size=512,sp=248,elr=256,spsr=264,esr=272,tpidr=280,tpidrro=288,
              generation=296,phase=304,count=312,token=320)
CONTROLS = dict(mair=0x44,tcr=0x80a03020,ttbr0=TABLES,ttbr1=0,
                sctlr=0x30d80819,reset_sctlr=0x00c50838,cpacr=0)
FORMAT, PLATFORM = 'veyra-context-boot-1','a53-qemu-9.2-context'


@dataclass(frozen=True)
class Artifact:
    elf: bytes
    manifest: dict
    stats: dict


def pattern(seed,i):
    return seed ^ (((i+1)*0x0101010101010101)&U64)


def _tables():
    data=bytearray(12288)
    struct.pack_into('<Q',data,8,0x40205003)
    struct.pack_into('<Q',data,4096+8,0x40206003)
    rx,ro,rw=0x0040000000000783,0x0060000000000783,0x0060000000000703
    for i in [0,1,2,3,4,5,6,*range(256,264)]:
        flags=rx if i<2 else rw if i==3 or i>=256 else ro
        struct.pack_into('<Q',data,8192+i*8,(TEXT+i*4096)|flags)
    return bytes(data)


def _ro():
    out=bytearray(4096)
    for i,name in enumerate(('RETURN','REJECT','UNEXPECTED')):
        b=('VEYRA-R7 '+name+'\n\0').encode()
        out[32*i:32*i+len(b)]=b
        struct.pack_into('<QQ',out,128+16*i,0x20026,i)
    return bytes(out)


class _Emitter:
    def __init__(self):
        self.text=bytearray();self.labels={};self.fixups=[];self.h={};self.ops=[]
        self.phase=0;self.line=0
        self.stats=dict(source_stream_iterations=0,source_body_entries=0,
            source_operations_emitted=0,source_lines=0,source_line_visits={},
            source_utf8_bytes=0,statements=0,tokens_consumed=0,max_transient_source_tokens=0,
            native_instructions_committed=0,native_bytes_committed=0,fixup_count=0,
            patch_writes=0,emission_window_operations=1,declared_architecture=dict(
                source_body_replays=0,source_seek_calls=0,finalizer_source_reads=0,
                retained_body_ast_nodes=0,retained_source_body_text_bytes=0,
                optimizer_passes=0,external_subprocess_invocations=0))

    def fail(self,message):
        raise CompileError(f'line {self.line}: {message}')

    def number(self,s,maximum=U64):
        if not UINT.fullmatch(s):self.fail('expected unsigned literal')
        try:v=int(s,16 if s.lower().startswith('0x') else 10)
        except ValueError:self.fail('literal budget exceeded')
        if v>maximum:self.fail('literal outside admitted range')
        return v

    @property
    def pc(self):return TEXT+len(self.text)

    def label(self,name):
        if name in self.labels:self.fail('duplicate label')
        self.labels[name]=self.pc

    def emit(self,w):
        if len(self.text)>=8192:self.fail('text budget exceeded')
        p=self.pc;self.text.extend(struct.pack('<I',w))
        self.stats['native_instructions_committed']+=1
        self.stats['native_bytes_committed']+=4
        return p

    def pad(self,index):
        if len(self.text)>index*4:self.fail('fixed code region overflow')
        while len(self.text)<index*4:self.emit(0xd503201f)

    def const(self,r,v,chunks=2):
        if not 0<=v<1<<(16*chunks):self.fail('constant width overflow')
        for half in range(chunks):
            self.emit((0xd2800000 if half==0 else 0xf2800000)|(half<<21)|(((v>>(half*16))&65535)<<5)|r)

    def imm(self,d,n,v=0,sub=False,flags=False):
        self.emit(0x91000000|(int(sub)<<30)|(int(flags)<<29)|(v<<10)|(n<<5)|d)

    def cmp(self,n,m):self.emit(0xeb00001f|(m<<16)|(n<<5))
    def mov(self,d,m):self.emit(0xaa0003e0|(m<<16)|d)
    def mrs(self,d,name):self.emit(READS[name]|d)
    def msr(self,name,n):self.emit(WRITES[name]|n)
    def mem(self,r,n,off,load=False):
        self.emit((0xf9400000 if load else 0xf9000000)|((off//8)<<10)|(n<<5)|r)
    def pair(self,r,t,n,off,load=False,mode='offset'):
        base={'offset':0xa9000000,'pre':0xa9800000,'post':0xa8800000}[mode]
        self.emit(base|(int(load)<<22)|(((off//8)&127)<<15)|(t<<10)|(n<<5)|r)
    def branch(self,target,cond=None):
        p=self.emit(0x14000000 if cond is None else 0x54000000|cond)
        self.fixups.append(dict(kind='branch26' if cond is None else 'branch19',
            section='text',offset=p-TEXT,site_va=p,target=target,target_va=0,
            mask=0x03ffffff if cond is None else 0x00ffffe0,signed=True,scale=4,
            min=-134217728 if cond is None else -1048576,
            max=134217724 if cond is None else 1048572,value=0))

    def bootstrap(self):
        self.label('entry');self.emit(0xd5034fdf);self.mrs(9,'currentel')
        self.imm(31,9,4,True,True);self.branch('unexpected',1);self.emit(0xd50041bf)
        self.mrs(9,'sctlr');self.const(10,CONTROLS['reset_sctlr']);self.cmp(9,10);self.branch('unexpected',1)
        self.const(9,VECTOR);self.msr('vbar',9);self.emit(0xd5033fdf)
        self.msr('cpacr',31);self.emit(0xd5033fdf);self.const(9,EX_TOP);self.imm(31,9)
        self.const(28,EX_FLOOR);self.const(29,0,1)
        for name in ('mair','tcr','ttbr0'):
            self.const(9,CONTROLS[name],4);self.msr(name,9)
        self.msr('ttbr1',31)
        for w in (0xd5033fdf,0xd5033f9f,0xd508871f,0xd508751f,0xd5033f9f,0xd5033fdf):self.emit(w)
        self.const(9,CONTROLS['sctlr'],4);self.label('enable_write');self.msr('sctlr',9);self.emit(0xd5033fdf)
        self.label('after_enable')
        for r,name in enumerate(('sctlr','mair','tcr','ttbr0','ttbr1'),19):self.mrs(r,name)
        self.label('mmu_live');self.const(9,TASK_FLOOR+self.h['stack_extent']);self.msr('sp_el0',9)
        self.const(9,TEXT+256*4);self.msr('elr',9);self.const(9,0x3c4,1);self.msr('spsr',9)
        self.const(28,TASK_FLOOR);self.const(29,0,1);self.const(30,TEXT+128*4)
        self.label('launch_eret');self.emit(0xd69f03e0);self.branch('unexpected')
        self.pad(128);self.label('task_done');self.emit(0xd50041bf);self.branch('report_return');self.pad(256)

    def frame(self):
        self.label('task_entry');self.imm(9,31);self.emit(0xeb1c0129);self.branch('unexpected',3)
        self.imm(31,9,64,True,True);self.branch('unexpected',3)
        self.pair(29,30,31,-16,mode='pre');self.imm(29,31);self.imm(31,31,48,True)
        seed=self.h['seed'];self.const(9,seed^0xa5a5a5a5a5a5a5a5,4)
        for off in (0,16,32):self.pair(9,9,31,off)
        for name,xor in (('tpidr',0x1111111111111111),('tpidrro',0x2222222222222222)):
            self.const(9,seed^xor,4);self.msr(name,9)
        self.const(9,self.h['nzcv']<<28,4);self.msr('nzcv',9)
        for i in [*range(28),30]:self.const(i,pattern(seed,i),4)
        self.pad(447)

    def suspend(self):self.label('svc');self.emit(0xd4000ee1)

    def task_return(self):
        self.label('resume_first');self.emit(0xd4000ee1 if self.h['probe']=='duplicate' else 0xd503201f)
        self.label('resume_body');self.mrs(9,'tpidr');self.mrs(10,'tpidrro')
        for i in range(3):self.pair(11+2*i,12+2*i,31,16*i,True)
        self.imm(31,29);self.pair(29,30,31,16,True,'post');self.label('task_ret');self.emit(0xd65f03c0)

    def adapter(self):
        self.pad(512);self.label('context_entry');self.imm(31,31,512,True)
        for i in range(0,30,2):self.pair(i,i+1,31,8*i)
        self.mem(30,31,240)
        for name,off in (('sp_el0',248),('elr',256),('spsr',264),('esr',272),('tpidr',280),('tpidrro',288)):
            self.mrs(9,name);self.mem(9,31,off)
        self.label('raw_saved');self.const(0,DATA)
        self.mem(1,0,304,True);self.imm(31,1,0,True,True);self.branch('report_reject',1)
        g=self.h['generation'];self.const(2,g,1)
        for off in (296,320):self.mem(1,0,off,True);self.cmp(1,2);self.branch('report_reject',1)
        self.mem(1,0,312,True);self.imm(31,1,0,True,True);self.branch('report_reject',1)
        self.mem(1,31,272,True);self.const(2,0x56000077);self.cmp(1,2);self.branch('report_reject',1)
        for off in range(0,288,16):self.pair(1,2,31,off,True);self.pair(1,2,0,off)
        self.mem(1,31,288,True);self.mem(1,0,288);self.const(1,1,1)
        self.label('record_publish');self.mem(1,0,304)
        self.label('clobber')
        for i in [*range(28),29,30]:self.const(i,0,1)
        self.const(28,EX_FLOOR)
        for name in ('nzcv','sp_el0','elr','spsr','tpidr','tpidrro'):self.msr(name,31)
        self.const(0,DATA);self.label('probe')
        v,off={'none':(g,320),'duplicate':(g,320),'stale':(g+1,320),
            'bad_sp':(TASK_TOP+16,248),'bad_pc':(TEXT+449*4,256),
            'bad_pstate':((self.h['nzcv']<<28)|0x3c5,264),'bad_floor':(TASK_FLOOR+16,224)}[self.h['probe']]
        self.const(1,v,4);self.mem(1,0,off)
        self.label('validate');self.mem(1,0,304,True);self.imm(31,1,1,True,True);self.branch('report_reject',1)
        self.const(2,g,1)
        for off in (296,320):self.mem(1,0,off,True);self.cmp(1,2);self.branch('report_reject',1)
        self.mem(1,0,312,True);self.imm(31,1,0,True,True);self.branch('report_reject',1)
        for off,v in ((248,TASK_FLOOR+self.h['stack_extent']-64),(256,TEXT+448*4),
                      (264,(self.h['nzcv']<<28)|0x3c4),(224,TASK_FLOOR),(272,0x56000077)):
            self.mem(1,0,off,True);self.const(2,v,4);self.cmp(1,2);self.branch('report_reject',1)
        self.label('consume');self.mem(31,0,320);self.const(1,2,1);self.mem(1,0,304)
        self.const(1,1,1);self.mem(1,0,312)
        self.label('restore')
        for off,name in ((248,'sp_el0'),(256,'elr'),(264,'spsr'),(280,'tpidr'),(288,'tpidrro')):
            self.mem(1,0,off,True);self.msr(name,1)
        self.mov(30,0)
        for i in range(0,30,2):self.pair(i,i+1,30,8*i,True)
        self.mem(30,30,240,True);self.imm(31,31,512)
        self.label('eret_resume');self.emit(0xd69f03e0);self.branch('unexpected');self.pad(896)

    def report(self,number):
        self.const(0,4,1);self.const(1,RO+32*number);self.emit(0xd45e0000)
        self.const(0,0x18,1);self.const(1,RO+128+16*number);self.emit(0xd45e0000);self.branch('park')

    def finish(self):
        self.adapter();self.label('report_return');self.report(0)
        self.label('report_reject');self.imm(31,31,512);self.report(1)
        self.label('unexpected');self.emit(0xd50041bf)
        for r,name in ((24,'esr'),(25,'elr'),(26,'far')):self.mrs(r,name)
        self.imm(27,31);self.label('report_exception');self.report(2)
        self.label('park');self.emit(0xd503207f);self.branch('park');self.label('code_end');self.pad(1024)
        self.label('vector_base')
        for i in range(16):
            self.branch('context_entry' if i==0 else 'unexpected')
            for _ in range(31):self.emit(0xd503201f)
        self.pad(2048)
        for f in self.fixups:
            target=self.labels[f['target']];d=target-f['site_va']
            if d%4 or not f['min']<=d<=f['max']:self.fail('branch range')
            field=(d//4)&(0x3ffffff if f['kind']=='branch26' else 0x7ffff)
            old=struct.unpack_from('<I',self.text,f['offset'])[0]
            patch=field if f['kind']=='branch26' else field<<5
            struct.pack_into('<I',self.text,f['offset'],(old&~f['mask'])|patch)
            f.update(target_va=target,value=d);self.stats['patch_writes']+=1
        self.stats['fixup_count']=len(self.fixups)
        record=bytearray(4096)
        struct.pack_into('<Q',record,296,self.h['generation']);struct.pack_into('<Q',record,320,self.h['generation'])
        header=struct.pack('<16sHHIQQQIHHHHHH',b'\x7fELF\x02\x01\x01'+bytes(9),2,183,1,TEXT,64,0,0,64,56,4,0,0,0)
        for off,addr,size,flags in ((4096,TEXT,8192,5),(12288,RO,4096,4),(16384,DATA,4096,6),(20480,TABLES,12288,4)):
            header+=struct.pack('<IIQQQQQQ',1,flags,off,addr,addr,size,size,4096)
        elf=header.ljust(4096,b'\0')+self.text+_ro()+record+_tables()
        layout=dict(TEXT=TEXT,RO=RO,DATA=DATA,TABLES=TABLES,VECTOR=VECTOR,
            exception_low=EX_LOW,exception_top=EX_TOP,exception_floor=EX_FLOOR,
            task_low=TASK_LOW,task_top=TASK_TOP,task_floor=TASK_FLOOR,
            initial_task_sp=TASK_FLOOR+self.h['stack_extent'],text_size=8192,elf_size=32768)
        m=dict(format=FORMAT,platform=PLATFORM,**self.h,labels=self.labels,fixups=self.fixups,
               layout=layout,controls=dict(CONTROLS),record=dict(RECORD),operations=self.ops,stats=self.stats)
        return Artifact(bytes(elf),m,dict(self.stats))

    def statement(self,line,t):
        self.line=line;p=self.phase
        if p==0:
            if t!=['veyra-context-boot','1']:self.fail('source edition')
        elif p==1:
            if t!=['platform',PLATFORM]:self.fail('platform')
        elif p in (2,3,4,5):
            key=('seed','nzcv','generation','stack_extent')[p-2]
            if len(t)!=2 or t[0]!=key:self.fail('expected '+key)
            v=self.number(t[1],{'seed':U64,'nzcv':15,'generation':65534,'stack_extent':15872}[key])
            if key=='generation' and v==0:self.fail('generation zero')
            if key=='stack_extent' and (v<64 or v%16):self.fail('task stack extent')
            self.h[key]=v
        elif p==6:
            if len(t)!=2 or t[0]!='probe' or t[1] not in PROBES:self.fail('probe')
            self.h['probe']=t[1]
        elif p==7:
            if t!=['fn','task']:self.fail('task declaration')
            self.stats['source_body_entries']+=1;self.bootstrap()
        elif p in (8,9,10):
            name=('frame','suspend','return')[p-8]
            if t!=[name]:self.fail('expected '+name)
            self.ops.append(dict(line=line,op=name));self.stats['source_operations_emitted']+=1
            (self.frame,self.suspend,self.task_return)[p-8]()
        elif p==11:
            if t!=['end']:self.fail('expected end')
        else:self.fail('trailing statement')
        self.phase+=1


def compile_source(text):
    e=_Emitter()
    for line,tokens in _Source(text,e.stats):e.statement(line,tokens)
    if e.phase!=12:e.fail('incomplete source')
    return e.finish()
