"""Streaming direct emitter for the closed R9 physical-timer IRQ image."""
from __future__ import annotations

from dataclasses import dataclass
import struct

from context_boot.emitter import _Emitter as _Primitives
from mmu_boot.emitter import _Source, CompileError

TEXT, RO, DATA, TABLES, USER = 0x40200000, 0x40204000, 0x40205000, 0x40206000, 0x40209000
DEVICE_L2, DEVICE_L3 = 0x4020a000, 0x4020b000
GICD, GICC = 0x08000000, 0x08010000
VECTOR = TEXT + 12288
EX_LOW, EX_TOP, EX_FLOOR = 0x40300000, 0x40304000, 0x40300200
K_LOW, K_TOP, K_FLOOR = 0x40304000, 0x40308000, 0x40304200
U_LOW, U_TOP = 0x40308000, 0x40309000
U64 = (1 << 64)-1
PROBES = ('none','kernel_stale','kernel_bad_sp','kernel_bad_pc',
          'kernel_bad_pstate','kernel_bad_floor','kernel_bad_irq','user_stale','user_bad_sp',
          'user_bad_pc','user_bad_pstate')
RECORD = dict(size=512,sp=248,elr=256,spsr=264,esr=272,tpidr=280,tpidrro=288,
              generation=296,phase=304,count=312,token=320,entered=328,irq_id=272)
CONTROLS = dict(mair=0x44,tcr=0x80a03020,ttbr0=TABLES,ttbr1=0,
                sctlr=0x30d80819,reset_sctlr=0x00c50838,cpacr=0)
FORMAT, PLATFORM = 'veyra-irq-boot-1','a53-qemu-9.2-irq'

@dataclass(frozen=True)
class Artifact:
    elf: bytes
    manifest: dict
    stats: dict


def pattern(seed,i):
    return seed ^ (((i+1)*0x0101010101010101)&U64)


def _tables():
    data=bytearray(12288)
    struct.pack_into('<Q',data,0,DEVICE_L2|3)
    struct.pack_into('<Q',data,8,(TABLES+4096)|3)
    struct.pack_into('<Q',data,4104,(TABLES+8192)|3)
    rx,ro,rw=0x0040000000000783,0x0060000000000783,0x0060000000000703
    urx,urw=0x00200000000007c3,0x0060000000000743
    for i in [*range(12),*range(256,265)]:
        flags=rx if i<4 else urx if i==9 else urw if i==264 else rw if i==5 or i>=256 else ro
        struct.pack_into('<Q',data,8192+i*8,(TEXT+i*4096)|flags)
    return bytes(data)


def _device_tables():
    data=bytearray(8192)
    struct.pack_into('<Q',data,64*8,DEVICE_L3|3)
    for i,base in ((0,GICD),(16,GICC)):
        struct.pack_into('<Q',data,4096+i*8,base|0x0060000000000707)
    return bytes(data)


def _ro():
    out=bytearray(4096)
    for i,name in enumerate(('RETURN','REJECT','FAULT','UNEXPECTED')):
        b=('VEYRA-R9 '+name+'\n\0').encode('ascii')
        out[32*i:32*i+len(b)]=b
        struct.pack_into('<QQ',out,192+16*i,0x20026,i)
    return bytes(out)


class _Emitter(_Primitives):
    def __init__(self):
        super().__init__()
        self.user=bytearray()
        self.section='text'

    @property
    def buf(self):
        return self.text if self.section=='text' else self.user

    @property
    def base(self):
        return TEXT if self.section=='text' else USER

    @property
    def pc(self):
        return self.base+len(self.buf)

    def emit(self,w):
        if len(self.buf)>=(16384 if self.section=='text' else 4096):
            self.fail('section instruction budget exceeded')
        p=self.pc;self.buf.extend(struct.pack('<I',w))
        self.stats['native_instructions_committed']+=1
        self.stats['native_bytes_committed']+=4
        return p

    def pad(self,index):
        if len(self.buf)>index*4:self.fail('fixed code region overflow')
        while len(self.buf)<index*4:self.emit(0xd503201f)

    def branch(self,target,cond=None):
        p=self.emit(0x14000000 if cond is None else 0x54000000|cond)
        self.fixups.append(dict(kind='branch26' if cond is None else 'branch19',
            section=self.section,offset=p-self.base,site_va=p,target=target,target_va=0,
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
        self.label('mmu_live');self.branch('irq_setup');self.label('user_launch_setup')
        self.const(9,U_TOP);self.msr('sp_el0',9)
        self.const(9,USER);self.msr('elr',9);self.const(9,0,1);self.msr('spsr',9)
        self.tls(self.h['seed'])
        for i in range(31):self.const(i,0,1)
        self.const(30,USER+224*4);self.label('launch_user');self.emit(0xd69f03e0);self.branch('unexpected')
        self.pad(144);self.label('irq_setup')
        self.emit(0xd51be23f);self.emit(0xd5033f9f)
        self.const(9,GICD);self.const(11,GICC);self.const(10,0,1)
        self.mem32(10,9,0);self.mem32(10,11,0)
        self.const(10,0xffff0000);self.mem32(10,9,0x180);self.mem32(10,9,0x280)
        self.mem32(31,9,0x80);self.const(10,0x80808080);self.mem32(10,9,0x41c)
        self.mem32(31,9,0xc04);self.const(10,0xff,1);self.mem32(10,11,4);self.mem32(31,11,8)
        self.const(10,0x40000000);self.mem32(10,9,0x100);self.const(10,1,1)
        self.mem32(10,11,0);self.mem32(10,9,0);self.emit(0xd5033f9f);self.emit(0xd5033fdf)
        self.branch('user_launch_setup')

    def tls(self,seed):
        for name,xor in (('tpidr',0x1111111111111111),('tpidrro',0x2222222222222222)):
            self.const(9,seed^xor,4);self.msr(name,9)

    def user_frame(self):
        self.label('user_entry');self.pair(29,30,31,-16,mode='pre');self.imm(29,31);self.imm(31,31,48,True)
        seed=self.h['seed'];self.const(9,seed^0xa5a5a5a5a5a5a5a5,4)
        for off in (0,16,32):self.pair(9,9,31,off)
        self.const(9,seed^0x1111111111111111,4);self.msr('tpidr',9)
        self.const(9,self.h['nzcv']<<28,4);self.msr('nzcv',9)
        for i in [*range(29),30]:self.const(i,pattern(seed,i),4)

    def mem32(self,r,base,offset,load=False):
        if offset%4 or not 0<=offset<=16380:self.fail('device offset width')
        self.emit((0xb9400000 if load else 0xb9000000)|((offset//4)<<10)|(base<<5)|r)

    def syscall(self):
        self.pad(192);self.label('user_svc');self.emit(0xd4001101)

    def user_body_return(self):
        self.label('user_resume_first');self.emit(0xd503201f)
        self.label('user_resume_body');self.mrs(9,'tpidr');self.mrs(10,'tpidrro')
        for i in range(3):self.pair(11+2*i,12+2*i,31,16*i,True)
        self.imm(31,29);self.pair(29,30,31,16,True,'post');self.label('user_ret');self.emit(0xd65f03c0)
        self.pad(224);self.label('user_done');self.emit(0xd4001121)
        self.label('user_stop');self.branch('user_stop')

    def kernel_frame(self):
        self.label('kernel_entry');self.imm(9,31);self.emit(0xeb1c0129);self.branch('unexpected',3)
        self.imm(31,9,64,True,True);self.branch('unexpected',3)
        self.pair(29,30,31,-16,mode='pre');self.imm(29,31);self.imm(31,31,48,True)
        seed=self.h['seed']^0x3333333333333333
        self.const(9,seed^0xa5a5a5a5a5a5a5a5,4)
        for off in (0,16,32):self.pair(9,9,31,off)
        self.tls(seed);self.const(9,(self.h['nzcv']^15)<<28,4);self.msr('nzcv',9)
        for i in [*range(28),30]:self.const(i,pattern(seed,i),4)

    def timer_irq(self):
        self.pad(936);self.label('kernel_timer')
        self.emit(0xd51be25f);self.const(9,1,1);self.emit(0xd51be229);self.emit(0xd5033fdf)
        self.emit(0xd53be229);self.imm(31,9,5,True,True);self.branch('unexpected',1)
        self.const(9,(self.h['nzcv']^15)<<28,4);self.msr('nzcv',9)
        self.const(9,pattern(self.h['seed']^0x3333333333333333,9),4)
        self.pad(959);self.label('kernel_unmask');self.emit(0xd50342ff)

    def kernel_body_return(self):
        self.label('kernel_resume_first');self.emit(0xd503201f)
        self.label('kernel_resume_body');self.mrs(9,'tpidr');self.mrs(10,'tpidrro')
        for i in range(3):self.pair(11+2*i,12+2*i,31,16*i,True)
        self.imm(31,29);self.pair(29,30,31,16,True,'post');self.label('kernel_ret');self.emit(0xd65f03c0)

    def raw_save(self,prefix):
        self.imm(31,31,512,True)
        for i in range(0,30,2):self.pair(i,i+1,31,8*i)
        self.mem(30,31,240)
        for name,off in (('sp_el0',248),('elr',256),('spsr',264)):
            self.mrs(9,name);self.mem(9,31,off)
        if prefix=='kernel':
            self.const(9,GICC);self.label('irq_ack');self.mem32(9,9,12,True);self.mem(9,31,272)
        else:
            self.mrs(9,'esr');self.mem(9,31,272)
        for name,off in (('tpidr',280),('tpidrro',288)):
            self.mrs(9,name);self.mem(9,31,off)
        self.label(prefix+'_raw_saved')

    def eq(self,base,off,value):
        self.mem(1,base,off,True);self.const(2,value,4);self.cmp(1,2);self.branch('report_reject',1)

    def small_eq(self,base,off,value):
        self.mem(1,base,off,True);self.imm(31,1,value,True,True);self.branch('report_reject',1)

    def initial(self,base,phase):
        self.small_eq(base,304,phase);self.const(2,self.h['generation'],1)
        for off in (296,320):self.mem(1,base,off,True);self.cmp(1,2);self.branch('report_reject',1)
        self.small_eq(base,312,0)

    def copy_raw(self,prefix):
        for off in range(0,288,16):self.pair(1,2,31,off,True);self.pair(1,2,0,off)
        self.mem(1,31,288,True);self.mem(1,0,288);self.const(1,1,1)
        self.label(prefix+'_publish');self.mem(1,0,304)

    def clobber(self):
        for i in range(31):self.const(i,0,1)
        self.const(28,EX_FLOOR)
        for name in ('nzcv','sp_el0','elr','spsr','tpidr','tpidrro'):self.msr(name,31)

    def consume(self):
        self.mem(31,0,320);self.const(1,2,1);self.mem(1,0,304);self.const(1,1,1);self.mem(1,0,312)

    def restore(self,prefix,raw):
        for off,name in ((248,'sp_el0'),(256,'elr'),(264,'spsr'),(280,'tpidr'),(288,'tpidrro')):
            self.mem(1,0,off,True);self.msr(name,1)
        self.mov(30,0)
        for i in range(0,30,2):self.pair(i,i+1,30,8*i,True)
        self.mem(30,30,240,True)
        if raw:self.imm(31,31,512)
        self.label(prefix+'_resume_eret');self.emit(0xd69f03e0);self.branch('unexpected')

    def user_adapter(self):
        self.pad(256);self.label('el0_entry');self.raw_save('user')
        self.mem(1,31,272,True)
        for syndrome,target in ((0x56000088,'user_capture'),(0x56000089,'finish_validate')):
            self.const(2,syndrome);self.cmp(1,2);self.branch(target,0)
        self.branch('user_fault')
        self.pad(384);self.label('user_capture');self.const(0,DATA);self.initial(0,0)
        for off,value in ((248,U_TOP-64),(256,USER+193*4),(264,self.h['nzcv']<<28),(272,0x56000088)):
            self.eq(31,off,value)
        self.copy_raw('user');self.label('kernel_enter');self.const(3,DATA+512);self.initial(3,0)
        self.small_eq(3,328,0);self.const(1,1,1);self.label('kernel_enter_commit');self.mem(1,3,328)
        for i in range(31):self.const(i,0,1)
        self.const(28,K_FLOOR);self.msr('nzcv',31)
        self.const(9,K_FLOOR+self.h['stack_extent']);self.msr('sp_el0',9)
        self.const(9,TEXT+768*4);self.msr('elr',9);self.const(9,0x3c4,1);self.msr('spsr',9)
        self.tls(self.h['seed']^0x3333333333333333);self.const(30,TEXT+1024*4)
        self.imm(31,31,512);self.label('enter_kernel_eret');self.emit(0xd69f03e0);self.branch('unexpected')

    def kernel_adapter(self):
        self.pad(1024);self.label('kernel_done');self.emit(0xd5034fdf);self.emit(0xd50041bf)
        self.const(28,EX_FLOOR);self.branch('user_return')
        self.pad(1120);self.label('kernel_capture');self.raw_save('kernel')
        self.small_eq(31,272,30);self.label('irq_disable');self.emit(0xd51be23f);self.emit(0xd5033fdf)
        self.emit(0xd53be229);self.imm(31,9,0,True,True);self.branch('report_reject',1)
        self.emit(0xd5033f9f);self.const(9,GICC);self.mem(10,31,272,True)
        self.label('irq_eoi');self.mem32(10,9,16);self.emit(0xd5033f9f);self.emit(0xd5033fdf)
        self.const(3,DATA);self.small_eq(3,304,1);self.const(2,self.h['generation'],1)
        for off in (296,320):self.mem(1,3,off,True);self.cmp(1,2);self.branch('report_reject',1)
        self.const(0,DATA+512);self.initial(0,0);self.small_eq(0,328,1);self.eq(31,272,30)
        self.copy_raw('kernel');self.label('kernel_clobber');self.clobber();self.const(0,DATA+512)
        self.label('kernel_probe');g=self.h['generation'];kp=((self.h['nzcv']^15)<<28)|0x344
        v,off={'kernel_stale':(g+1,320),'kernel_bad_sp':(K_TOP+16,248),
            'kernel_bad_pc':(TEXT+961*4,256),'kernel_bad_pstate':(kp|0x80,264),
            'kernel_bad_floor':(K_FLOOR+16,224),'kernel_bad_irq':(31,272)}.get(self.h['probe'],(g,320))
        self.const(1,v,4);self.mem(1,0,off);self.label('kernel_validate');self.initial(0,1)
        for off,v in ((248,K_FLOOR+self.h['stack_extent']-64),(256,TEXT+960*4),
                      (264,kp),(224,K_FLOOR),(272,30)):self.eq(0,off,v)
        self.label('kernel_consume');self.consume();self.label('kernel_restore');self.restore('kernel',True)

    def user_exit_adapter(self):
        self.pad(1536);self.label('user_return');self.clobber();self.const(0,DATA)
        self.label('user_probe');g=self.h['generation']
        v,off={'user_stale':(g+1,320),'user_bad_sp':(K_TOP,248),
            'user_bad_pc':(TEXT+768*4,256),'user_bad_pstate':((self.h['nzcv']<<28)|0x3c4,264)}.get(self.h['probe'],(g,320))
        self.const(1,v,4);self.mem(1,0,off);self.label('user_validate');self.initial(0,1)
        for off,v in ((248,U_TOP-64),(256,USER+193*4),(264,self.h['nzcv']<<28),(272,0x56000088)):
            self.eq(0,off,v)
        self.const(3,DATA+512)
        for off,v in ((304,2),(312,1),(320,0),(328,1)):self.small_eq(3,off,v)
        self.label('user_consume');self.consume();self.label('user_restore');self.restore('user',False)
        self.pad(1792);self.label('finish_validate');self.const(0,DATA);self.small_eq(0,304,2)
        self.const(2,g,1);self.mem(1,0,296,True);self.cmp(1,2);self.branch('report_reject',1)
        self.small_eq(0,312,1);self.small_eq(0,320,0);self.const(3,DATA+512)
        for off,v in ((304,2),(312,1),(320,0),(328,1)):self.small_eq(3,off,v)
        for off,v in ((248,U_TOP),(256,USER+225*4),(264,self.h['nzcv']<<28),(272,0x56000089)):
            self.eq(31,off,v)
        self.branch('report_return');self.pad(1984);self.label('user_fault')
        self.branch('unexpected')

    def report(self,number):
        self.const(0,4,1);self.const(1,RO+32*number);self.emit(0xd45e0000)
        self.const(0,0x18,1);self.const(1,RO+192+16*number);self.emit(0xd45e0000);self.branch('park')

    def platform_finish(self):
        for index,name,number in ((2304,'report_return',0),(2320,'report_reject',1),(2336,'report_fault',2)):
            self.pad(index);self.label(name);self.const(9,EX_TOP);self.imm(31,9);self.report(number)
        self.pad(2352);self.label('unexpected');self.emit(0xd50041bf)
        for r,name in ((24,'esr'),(25,'elr'),(26,'far')):self.mrs(r,name)
        self.imm(27,31);self.const(9,EX_TOP);self.imm(31,9);self.label('report_exception');self.report(3)
        self.pad(2384);self.label('park');self.emit(0xd503207f);self.branch('park');self.label('code_end')
        self.pad(3072);self.label('vector_base')
        for i in range(16):
            self.branch('kernel_capture' if i==1 else 'el0_entry' if i==8 else 'unexpected')
            for _ in range(31):self.emit(0xd503201f)
        self.pad(4096)

    def finish(self):
        # Both source bodies are already committed. Append fixed adapters; only
        # declared branch fields in committed instructions may change afterward.
        self.kernel_adapter();self.user_exit_adapter();self.platform_finish()
        self.labels['user_stack_target']=U_LOW
        self.section='user';self.pad(1024);self.section='text'
        for f in self.fixups:
            target=self.labels[f['target']];d=target-f['site_va']
            if d%4 or not f['min']<=d<=f['max']:self.fail('branch range')
            field=(d//4)&(0x3ffffff if f['kind']=='branch26' else 0x7ffff)
            buf=self.text if f['section']=='text' else self.user
            old=struct.unpack_from('<I',buf,f['offset'])[0]
            patch=field if f['kind']=='branch26' else field<<5
            struct.pack_into('<I',buf,f['offset'],(old&~f['mask'])|patch)
            f.update(target_va=target,value=d);self.stats['patch_writes']+=1
        self.fixups.sort(key=lambda f:f['site_va'])
        self.stats['fixup_count']=len(self.fixups)
        data=bytearray(4096)
        for base in (0,512):
            for off in (296,320):struct.pack_into('<Q',data,base+off,self.h['generation'])
        header=struct.pack('<16sHHIQQQIHHHHHH',b'\x7fELF\x02\x01\x01'+bytes(9),2,183,1,TEXT,64,0,0,64,56,6,0,0,0)
        for off,addr,size,flags in ((4096,TEXT,16384,5),(20480,RO,4096,4),
                (24576,DATA,4096,6),(28672,TABLES,12288,4),(40960,USER,4096,5),
                (45056,DEVICE_L2,8192,4)):
            header+=struct.pack('<IIQQQQQQ',1,flags,off,addr,addr,size,size,4096)
        elf=header.ljust(4096,b'\0')+self.text+_ro()+data+_tables()+self.user+_device_tables()
        layout=dict(TEXT=TEXT,RO=RO,DATA=DATA,TABLES=TABLES,USER=USER,VECTOR=VECTOR,
            exception_low=EX_LOW,exception_top=EX_TOP,exception_floor=EX_FLOOR,
            kernel_low=K_LOW,kernel_top=K_TOP,kernel_floor=K_FLOOR,user_low=U_LOW,user_top=U_TOP,
            initial_kernel_sp=K_FLOOR+self.h['stack_extent'],initial_user_sp=U_TOP,
            text_size=16384,user_size=4096,elf_size=53248,
            DEVICE_L2=DEVICE_L2,DEVICE_L3=DEVICE_L3,GICD=GICD,GICC=GICC)
        manifest=dict(format=FORMAT,platform=PLATFORM,**self.h,labels=self.labels,fixups=self.fixups,
                      layout=layout,controls=dict(CONTROLS),record=dict(RECORD),operations=self.ops,stats=self.stats)
        return Artifact(bytes(elf),manifest,dict(self.stats))

    def statement(self,line,t):
        self.line=line;p=self.phase
        if p==0:
            if t!=['veyra-irq-boot','1']:self.fail('source edition')
        elif p==1:
            if t!=['platform',PLATFORM]:self.fail('platform')
        elif p in (2,3,4,5):
            key=('seed','nzcv','generation','stack_extent')[p-2]
            if len(t)!=2 or t[0]!=key:self.fail('expected '+key)
            v=self.number(t[1],{'seed':U64,'nzcv':15,'generation':65534,'stack_extent':15872}[key])
            if key=='generation' and v==0:self.fail('generation zero')
            if key=='stack_extent' and (v<64 or v%16):self.fail('kernel stack extent')
            self.h[key]=v
        elif p==6:
            if len(t)!=2 or t[0]!='probe' or t[1] not in PROBES:self.fail('probe')
            self.h['probe']=t[1]
        elif p==7:
            if t!=['fn','user']:self.fail('user declaration')
            self.stats['source_body_entries']+=1;self.bootstrap();self.section='user'
        elif p in (8,9,10,13,14,15):
            name,action={8:('frame',self.user_frame),9:('syscall',self.syscall),
                10:('return',self.user_body_return),13:('frame',self.kernel_frame),
                14:('timer_irq',self.timer_irq),15:('return',self.kernel_body_return)}[p]
            if t!=[name]:self.fail('expected '+name)
            self.ops.append(dict(line=line,op=name,body='user' if p<12 else 'kernel'))
            self.stats['source_operations_emitted']+=1;action()
        elif p in (11,16):
            if t!=['end']:self.fail('expected end')
        elif p==12:
            if t!=['fn','kernel']:self.fail('kernel declaration')
            self.stats['source_body_entries']+=1;self.section='text';self.user_adapter();self.pad(768)
        else:self.fail('trailing statement')
        self.phase+=1


def compile_source(text):
    emitter=_Emitter()
    for line,tokens in _Source(text,emitter.stats):emitter.statement(line,tokens)
    if emitter.phase!=17:emitter.fail('incomplete source')
    return emitter.finish()
