"""One-forward-traversal direct A64 emitter for two controlled R10 tasks.

Only primitive encoders are inherited; no checker, evaluator or subprocess.
"""
from __future__ import annotations
from dataclasses import dataclass
import struct
from context_boot.emitter import _Emitter as _Primitives
from mmu_boot.emitter import _Source, CompileError

TEXT, RO, DATA, TABLES, USER = 0x40200000, 0x40208000, 0x40209000, 0x4020a000, 0x4020d000
DEVICE_L2, DEVICE_L3 = 0x4020f000, 0x40210000
GICD, GICC, VECTOR = 0x08000000, 0x08010000, TEXT+28672
EX_LOW, EX_TOP, EX_FLOOR = 0x40300000, 0x40304000, 0x40300200
U64 = (1 << 64)-1
PROBES = ('none','a_stale_run','b_stale_run','a_kernel_stale','b_kernel_stale','a_user_stale','b_user_stale')
RECORD = dict(size=512,sp=248,elr=256,spsr=264,esr=272,irq_id=272,tpidr=280,tpidrro=288,
              generation=296,phase=304,count=312,token=320,entered=328)
DISPATCH = dict(current=2048,transfer=2056,step=2064,a_slot=2112,b_slot=2144,phase=0,epoch=8,token=16,count=24)
CONTROLS = dict(mair=0x44,tcr=0x80a03020,ttbr0=TABLES,ttbr1=0,sctlr=0x30d80819,reset_sctlr=0x00c50838,cpacr=0)
FORMAT, PLATFORM = 'veyra-dispatch-boot-1','a53-qemu-9.2-dispatch'

@dataclass(frozen=True)
class Artifact:
    elf: bytes
    manifest: dict
    stats: dict


def pattern(seed,i):return seed ^ (((i+1)*0x0101010101010101)&U64)


def _tables():
    data=bytearray(12288)
    struct.pack_into('<Q',data,0,DEVICE_L2|3);struct.pack_into('<Q',data,8,(TABLES+4096)|3)
    struct.pack_into('<Q',data,4104,(TABLES+8192)|3)
    rx,ro,rw=0x0040000000000783,0x0060000000000783,0x0060000000000703
    urx,urw=0x00200000000007c3,0x0060000000000743
    for i in [*range(17),*range(256,270)]:
        flags=rx if i<8 else urx if i in (13,14) else urw if i in (268,269) else rw if i==9 or i>=256 else ro
        struct.pack_into('<Q',data,8192+i*8,(TEXT+i*4096)|flags)
    return bytes(data)


def _device_tables():
    data=bytearray(8192);struct.pack_into('<Q',data,64*8,DEVICE_L3|3)
    for i,base in ((0,GICD),(16,GICC)):struct.pack_into('<Q',data,4096+i*8,base|0x0060000000000707)
    return bytes(data)


def _ro():
    data=bytearray(4096)
    for i,name in enumerate(('RETURN','REJECT','FAULT','UNEXPECTED')):
        message=('VEYRA-R10 '+name+'\n\0').encode('ascii');data[i*32:i*32+len(message)]=message
        struct.pack_into('<QQ',data,192+16*i,0x20026,i)
    return bytes(data)


class _Emitter(_Primitives):
    def __init__(self):
        super().__init__();self.user=bytearray();self.section='text';self.task=0
    @property
    def buf(self):return self.text if self.section=='text' else self.user
    @property
    def base(self):return TEXT if self.section=='text' else USER
    @property
    def pc(self):return self.base+len(self.buf)
    @property
    def prefix(self):return 'a' if self.task==0 else 'b'
    @property
    def generation(self):return self.h['generation']+self.task
    @property
    def seed(self):return self.h['seed']^(0x5555555555555555 if self.task else 0)
    @property
    def nzcv(self):return self.h['nzcv']^(5 if self.task else 0)
    @property
    def kfloor(self):return 0x40304200+self.task*16384
    @property
    def usp(self):return 0x4030d000+self.task*4096
    @property
    def ucode(self):return USER+self.task*4096
    @property
    def urecord(self):return DATA+self.task*1024
    @property
    def krecord(self):return self.urecord+512
    @property
    def slot(self):return DATA+2112+self.task*32
    @property
    def kentry(self):return 1536+self.task*384
    @property
    def kdone(self):return 1792+self.task*384
    @property
    def kresume(self):return 1728+self.task*384
    def label_task(self,name):self.label(self.prefix+'_'+name)
    def emit(self,w):
        if len(self.buf)>=(32768 if self.section=='text' else 8192):self.fail('section instruction budget exceeded')
        p=self.pc;self.buf.extend(struct.pack('<I',w));self.stats['native_instructions_committed']+=1
        self.stats['native_bytes_committed']+=4;return p
    def pad(self,index):
        if len(self.buf)>index*4:self.fail(f'fixed code region overflow at word {index}, have {len(self.buf)//4}')
        while len(self.buf)<index*4:self.emit(0xd503201f)
    def branch(self,target,cond=None):
        p=self.emit(0x14000000 if cond is None else 0x54000000|cond)
        self.fixups.append(dict(kind='branch26' if cond is None else 'branch19',section=self.section,
            offset=p-self.base,site_va=p,target=target,target_va=0,mask=0x03ffffff if cond is None else 0x00ffffe0,
            signed=True,scale=4,min=-134217728 if cond is None else -1048576,
            max=134217724 if cond is None else 1048572,value=0))
    def mem32(self,r,base,offset,load=False):
        if offset%4 or not 0<=offset<=16380:self.fail('device offset width')
        self.emit((0xb9400000 if load else 0xb9000000)|((offset//4)<<10)|(base<<5)|r)
    def tls(self,seed):
        for name,xor in (('tpidr',0x1111111111111111),('tpidrro',0x2222222222222222)):
            self.const(9,seed^xor,4);self.msr(name,9)
    def eq(self,base,off,value):
        self.mem(1,base,off,True);self.const(2,value,4);self.cmp(1,2);self.branch('report_reject',1)
    def small_eq(self,base,off,value):
        self.mem(1,base,off,True);self.imm(31,1,value,True,True);self.branch('report_reject',1)
    def initial(self,base,phase):
        self.small_eq(base,304,phase);self.const(2,self.generation,1)
        for off in (296,320):self.mem(1,base,off,True);self.cmp(1,2);self.branch('report_reject',1)
        self.small_eq(base,312,0)
    def copy_raw(self,kind):
        for off in range(0,288,16):self.pair(1,2,31,off,True);self.pair(1,2,0,off)
        self.mem(1,31,288,True);self.mem(1,0,288);self.const(1,1,1);self.label_task(kind+'_publish');self.mem(1,0,304)
    def clobber(self):
        for i in range(31):self.const(i,0,1)
        self.const(28,EX_FLOOR)
        for name in ('nzcv','sp_el0','elr','spsr','tpidr','tpidrro'):self.msr(name,31)
    def consume(self):
        self.mem(31,0,320);self.const(1,2,1);self.mem(1,0,304);self.const(1,1,1);self.mem(1,0,312)
    def restore(self,kind):
        for off,name in ((248,'sp_el0'),(256,'elr'),(264,'spsr'),(280,'tpidr'),(288,'tpidrro')):
            self.mem(1,0,off,True);self.msr(name,1)
        self.mov(30,0)
        for i in range(0,30,2):self.pair(i,i+1,30,8*i,True)
        self.mem(30,30,240,True);self.label_task(kind+'_resume_eret');self.emit(0xd69f03e0);self.branch('unexpected')
    def dispatch_guard(self,current,step,phase,epoch,token,count):
        self.const(0,DATA+2048)
        for off,value in ((0,current),(8,0),(16,step)):self.small_eq(0,off,value)
        self.const(3,self.slot);self.small_eq(3,0,phase);self.eq(3,8,epoch);self.eq(3,16,token);self.small_eq(3,24,count)
    def dispatch_begin(self,kind,name):
        self.const(1,(kind<<8)|(self.task+1),1);self.label_task(name+'_dispatch_begin');self.mem(1,0,8)
    def dispatch_commit(self,name):self.label_task(name+'_dispatch_commit');self.mem(31,0,8)
    def dispatch_select(self,resume):
        tid=self.task+1;step=(3 if resume else 1)+self.task;g=self.generation
        if resume:
            self.const(3,self.slot);self.label_task('run_probe')
            value=g+(2 if self.h['probe']==self.prefix+'_stale_run' else 1);self.const(1,value,4);self.mem(1,3,16)
        self.dispatch_guard(0,step-1,2 if resume else 0,g+int(resume),g+int(resume),int(resume))
        if self.task or resume:
            self.const(4,DATA+2112+(1-self.task)*32);self.small_eq(4,0,3 if resume and self.task else 2)
        name='resume' if resume else 'fresh';self.dispatch_begin(2 if resume else 1,name)
        self.mem(31,3,16);self.const(1,1+int(resume),1);self.mem(1,3,24);self.const(1,1,1);self.mem(1,3,0)
        self.const(1,tid,1);self.mem(1,0,0);self.const(1,step,1);self.mem(1,0,16);self.dispatch_commit(name)
    def dispatch_suspend(self):
        self.dispatch_guard(self.task+1,self.task+1,1,self.generation,0,1);self.dispatch_begin(3,'suspend');self.mem(31,0,0)
        for off in (8,16):self.const(1,self.generation+1,4);self.mem(1,3,off)
        self.const(1,2,1);self.mem(1,3,0);self.dispatch_commit('suspend')
    def dispatch_finish(self):
        self.dispatch_guard(self.task+1,self.task+3,1,self.generation+1,0,2);self.dispatch_begin(4,'finish')
        self.mem(31,0,0);self.const(1,3,1);self.mem(1,3,0);self.dispatch_commit('finish')

    def bootstrap(self):
        self.label('entry');self.emit(0xd5034fdf);self.mrs(9,'currentel')
        self.imm(31,9,4,True,True);self.branch('unexpected',1);self.emit(0xd50041bf)
        self.mrs(9,'sctlr');self.const(10,CONTROLS['reset_sctlr']);self.cmp(9,10);self.branch('unexpected',1)
        self.const(9,VECTOR);self.msr('vbar',9);self.emit(0xd5033fdf)
        self.msr('cpacr',31);self.emit(0xd5033fdf);self.const(9,EX_TOP);self.imm(31,9)
        self.const(28,EX_FLOOR);self.const(29,0,1)
        for name in ('mair','tcr','ttbr0'):self.const(9,CONTROLS[name],4);self.msr(name,9)
        self.msr('ttbr1',31)
        for w in (0xd5033fdf,0xd5033f9f,0xd508871f,0xd508751f,0xd5033f9f,0xd5033fdf):self.emit(w)
        self.const(9,CONTROLS['sctlr'],4);self.label('enable_write');self.msr('sctlr',9);self.emit(0xd5033fdf)
        self.label('after_enable')
        for r,name in enumerate(('sctlr','mair','tcr','ttbr0','ttbr1'),19):self.mrs(r,name)
        self.label('mmu_live');self.branch('irq_setup');self.pad(64);self.label('irq_setup')
        self.emit(0xd51be23f);self.emit(0xd5033f9f);self.const(9,GICD);self.const(11,GICC);self.const(10,0,1)
        self.mem32(10,9,0);self.mem32(10,11,0);self.const(10,0xffff0000)
        self.mem32(10,9,0x180);self.mem32(10,9,0x280);self.mem32(31,9,0x80)
        self.const(10,0x80808080);self.mem32(10,9,0x41c);self.mem32(31,9,0xc04)
        self.const(10,0xff,1);self.mem32(10,11,4);self.mem32(31,11,8)
        self.const(10,0x40000000);self.mem32(10,9,0x100);self.const(10,1,1)
        self.mem32(10,11,0);self.mem32(10,9,0);self.emit(0xd5033f9f);self.emit(0xd5033fdf)
        self.branch('a_launch');self.common_adapters()
        for task,anchor in ((0,512),(1,768)):
            self.task=task;self.pad(anchor);self.launch()
        for task,anchor in ((0,1024),(1,1280)):
            self.task=task;self.pad(anchor);self.user_capture()
        self.task=0

    def raw_save(self,irq):
        self.imm(31,31,512,True)
        for i in range(0,30,2):self.pair(i,i+1,31,8*i)
        self.mem(30,31,240)
        for name,off in (('sp_el0',248),('elr',256),('spsr',264)):
            self.mrs(9,name);self.mem(9,31,off)
        if irq:
            self.const(9,GICC);self.label('irq_ack');self.mem32(9,9,12,True);self.mem(9,31,272)
        else:self.mrs(9,'esr');self.mem(9,31,272)
        for name,off in (('tpidr',280),('tpidrro',288)):
            self.mrs(9,name);self.mem(9,31,off)
        self.label('irq_raw_saved' if irq else 'el0_raw_saved')

    def route(self,suffix):
        self.const(9,DATA+2048);self.mem(0,9,0,True)
        self.imm(31,0,1,True,True);self.branch('a_'+suffix,0)
        self.imm(31,0,2,True,True);self.branch('b_'+suffix,0);self.branch('unexpected')

    def common_adapters(self):
        self.pad(256);self.label('el0_entry');self.raw_save(False);self.route('el0_route')
        for task,anchor in ((0,304),(1,320)):
            self.task=task;self.pad(anchor);self.label_task('el0_route');self.mem(1,31,272,True)
            for syndrome,suffix in ((0x56000088,'user_capture'),(0x56000089,'finish')):
                self.const(2,syndrome);self.cmp(1,2);self.branch(self.prefix+'_'+suffix,0)
            self.branch('unexpected')
        self.pad(384);self.label('irq_entry');self.raw_save(True);self.small_eq(31,272,30)
        self.label('irq_disable');self.emit(0xd51be23f);self.emit(0xd5033fdf)
        self.emit(0xd53be229);self.imm(31,9,0,True,True);self.branch('report_reject',1)
        self.emit(0xd5033f9f);self.const(9,GICC);self.mem(10,31,272,True)
        self.label('irq_eoi');self.mem32(10,9,16);self.emit(0xd5033f9f);self.emit(0xd5033fdf)
        self.route('kernel_capture')

    def launch(self):
        self.label_task('launch');self.dispatch_select(False)
        self.const(9,self.usp);self.msr('sp_el0',9);self.const(9,self.ucode);self.msr('elr',9)
        self.const(9,0,1);self.msr('spsr',9);self.tls(self.seed)
        for i in range(31):self.const(i,0,1)
        self.const(30,self.ucode+224*4);self.label_task('launch_eret');self.emit(0xd69f03e0);self.branch('unexpected')

    def user_capture(self):
        self.label_task('user_capture');self.const(0,self.urecord);self.initial(0,0)
        for off,value in ((248,self.usp-64),(256,self.ucode+193*4),(264,self.nzcv<<28),(272,0x56000088)):
            self.eq(31,off,value)
        self.copy_raw('user');self.label_task('kernel_enter');self.const(3,self.krecord);self.initial(3,0)
        self.small_eq(3,328,0);self.const(1,1,1);self.label_task('kernel_enter_commit');self.mem(1,3,328)
        for i in range(31):self.const(i,0,1)
        self.const(28,self.kfloor);self.msr('nzcv',31)
        self.const(9,self.kfloor+self.h['stack_extent']);self.msr('sp_el0',9)
        self.const(9,TEXT+self.kentry*4);self.msr('elr',9);self.const(9,0x3c4,1);self.msr('spsr',9)
        self.tls(self.seed^0x3333333333333333);self.const(30,TEXT+self.kdone*4)
        self.imm(31,31,512);self.label_task('enter_kernel_eret');self.emit(0xd69f03e0);self.branch('unexpected')

    def user_frame(self):
        self.label_task('user_entry');self.pair(29,30,31,-16,mode='pre');self.imm(29,31);self.imm(31,31,48,True)
        self.const(9,self.seed^0xa5a5a5a5a5a5a5a5,4)
        for off in (0,16,32):self.pair(9,9,31,off)
        self.const(9,self.seed^0x1111111111111111,4);self.msr('tpidr',9)
        self.const(9,self.nzcv<<28,4);self.msr('nzcv',9)
        for i in [*range(29),30]:self.const(i,pattern(self.seed,i),4)

    def syscall(self):
        self.pad(1024*self.task+192);self.label_task('user_svc');self.emit(0xd4001101)

    def body_return(self,kernel):
        kind='kernel' if kernel else 'user';self.label_task(kind+'_resume_first');self.emit(0xd503201f)
        self.label_task(kind+'_resume_body');self.mrs(9,'tpidr');self.mrs(10,'tpidrro')
        for i in range(3):self.pair(11+2*i,12+2*i,31,16*i,True)
        self.imm(31,29);self.pair(29,30,31,16,True,'post');self.label_task(kind+'_ret');self.emit(0xd65f03c0)
        if not kernel:
            self.pad(1024*self.task+224);self.label_task('user_done');self.emit(0xd4001121)
            self.label_task('user_stop');self.branch(self.prefix+'_user_stop')

    def kernel_frame(self):
        self.label_task('kernel_entry');self.imm(9,31);self.emit(0xeb1c0129);self.branch('unexpected',3)
        self.imm(31,9,64,True,True);self.branch('unexpected',3)
        self.pair(29,30,31,-16,mode='pre');self.imm(29,31);self.imm(31,31,48,True)
        seed=self.seed^0x3333333333333333;self.const(9,seed^0xa5a5a5a5a5a5a5a5,4)
        for off in (0,16,32):self.pair(9,9,31,off)
        self.tls(seed);self.const(9,(self.nzcv^15)<<28,4);self.msr('nzcv',9)
        for i in [*range(28),30]:self.const(i,pattern(seed,i),4)

    def timer_irq(self):
        self.pad(self.kentry+168);self.label_task('kernel_timer')
        self.emit(0xd51be25f);self.const(9,1,1);self.emit(0xd51be229);self.emit(0xd5033fdf)
        self.emit(0xd53be229);self.imm(31,9,5,True,True);self.branch('unexpected',1)
        self.const(9,(self.nzcv^15)<<28,4);self.msr('nzcv',9)
        self.const(9,pattern(self.seed^0x3333333333333333,9),4)
        self.pad(self.kentry+191);self.label_task('kernel_unmask');self.emit(0xd50342ff)

    def kernel_done(self):
        self.pad(self.kdone);self.label_task('kernel_done');self.emit(0xd5034fdf);self.emit(0xd50041bf)
        self.const(28,EX_FLOOR);self.branch(self.prefix+'_user_return')

    def kernel_capture(self):
        self.label_task('kernel_capture');self.const(3,self.urecord);self.initial(3,1)
        self.const(0,self.krecord);self.initial(0,0);self.small_eq(0,328,1);self.eq(31,272,30)
        self.copy_raw('kernel');self.label_task('kernel_clobber');self.clobber()
        self.dispatch_suspend();self.imm(31,31,512);self.branch('b_launch' if self.task==0 else 'a_kernel_resume')

    def kernel_resume_adapter(self):
        self.label_task('kernel_resume');self.dispatch_select(True);self.clobber();self.const(0,self.krecord)
        self.label_task('kernel_probe');self.const(1,self.generation+int(self.h['probe']==self.prefix+'_kernel_stale'),4)
        self.mem(1,0,320);self.label_task('kernel_validate');self.initial(0,1)
        for off,v in ((248,self.kfloor+self.h['stack_extent']-64),(256,TEXT+self.kresume*4),
                      (264,((self.nzcv^15)<<28)|0x344),(224,self.kfloor),(272,30)):
            self.eq(0,off,v)
        self.label_task('kernel_consume');self.consume();self.label_task('kernel_restore');self.restore('kernel')

    def user_return_adapter(self):
        self.label_task('user_return');self.clobber();self.const(0,self.urecord)
        self.label_task('user_probe');self.const(1,self.generation+int(self.h['probe']==self.prefix+'_user_stale'),4)
        self.mem(1,0,320);self.label_task('user_validate');self.initial(0,1)
        for off,v in ((248,self.usp-64),(256,self.ucode+193*4),(264,self.nzcv<<28),(272,0x56000088)):
            self.eq(0,off,v)
        self.const(3,self.krecord)
        for off,v in ((304,2),(312,1),(320,0),(328,1)):self.small_eq(3,off,v)
        self.label_task('user_consume');self.consume();self.label_task('user_restore');self.restore('user')

    def finish_adapter(self):
        self.label_task('finish');self.const(0,self.urecord);self.small_eq(0,304,2)
        self.const(2,self.generation,1);self.mem(1,0,296,True);self.cmp(1,2);self.branch('report_reject',1)
        self.small_eq(0,312,1);self.small_eq(0,320,0);self.const(3,self.krecord)
        for off,v in ((304,2),(312,1),(320,0),(328,1)):self.small_eq(3,off,v)
        for off,v in ((248,self.usp),(256,self.ucode+225*4),(264,self.nzcv<<28),(272,0x56000089)):
            self.eq(31,off,v)
        self.dispatch_finish()
        if self.task==0:self.imm(31,31,512);self.branch('b_kernel_resume')
        else:
            self.const(3,DATA+2112);self.small_eq(3,0,3)
            for off,v in ((0,0),(8,0),(16,4)):self.small_eq(0,off,v)
            self.branch('report_return')

    def report(self,number):
        self.const(0,4,1);self.const(1,RO+32*number);self.emit(0xd45e0000)
        self.const(0,0x18,1);self.const(1,RO+192+16*number);self.emit(0xd45e0000);self.branch('park')

    def platform_finish(self):
        for index,name,number in ((5632,'report_return',0),(5648,'report_reject',1),(5664,'report_fault',2)):
            self.pad(index);self.label(name);self.const(9,EX_TOP);self.imm(31,9);self.report(number)
        self.pad(5680);self.label('unexpected');self.emit(0xd50041bf)
        for r,name in ((24,'esr'),(25,'elr'),(26,'far')):self.mrs(r,name)
        self.imm(27,31);self.const(9,EX_TOP);self.imm(31,9);self.label('report_exception');self.report(3)
        self.pad(5712);self.label('park');self.emit(0xd503207f);self.branch('park');self.label('code_end')
        self.pad(7168);self.label('vector_base')
        for i in range(16):
            self.branch('irq_entry' if i==1 else 'el0_entry' if i==8 else 'unexpected')
            for _ in range(31):self.emit(0xd503201f)
        self.pad(8192)

    def finish(self):
        # Bodies have been committed; fixed profile adapters use headers only.
        for anchor,task,action in ((2304,0,self.kernel_capture),(2816,1,self.kernel_capture),
                (3328,0,self.kernel_resume_adapter),(3712,1,self.kernel_resume_adapter),
                (4096,0,self.user_return_adapter),(4480,1,self.user_return_adapter),
                (4864,0,self.finish_adapter),(5120,1,self.finish_adapter)):
            self.task=task;self.pad(anchor);action()
        self.platform_finish();self.section='user';self.pad(2048);self.section='text'
        for f in self.fixups:
            target=self.labels[f['target']];d=target-f['site_va']
            if d%4 or not f['min']<=d<=f['max']:self.fail('branch range')
            field=(d//4)&(0x3ffffff if f['kind']=='branch26' else 0x7ffff)
            buf=self.text if f['section']=='text' else self.user
            old=struct.unpack_from('<I',buf,f['offset'])[0];patch=field if f['kind']=='branch26' else field<<5
            struct.pack_into('<I',buf,f['offset'],(old&~f['mask'])|patch)
            f.update(target_va=target,value=d);self.stats['patch_writes']+=1
        self.fixups.sort(key=lambda f:f['site_va']);self.stats['fixup_count']=len(self.fixups)
        data=bytearray(4096)
        for task in range(2):
            for base in (task*1024,task*1024+512):
                for off in (296,320):struct.pack_into('<Q',data,base+off,self.h['generation']+task)
            for off in (8,16):struct.pack_into('<Q',data,2112+32*task+off,self.h['generation']+task)
        header=struct.pack('<16sHHIQQQIHHHHHH',b'\x7fELF\x02\x01\x01'+bytes(9),2,183,1,TEXT,64,0,0,64,56,6,0,0,0)
        for off,addr,size,flags in ((4096,TEXT,32768,5),(36864,RO,4096,4),(40960,DATA,4096,6),
                (45056,TABLES,12288,4),(57344,USER,8192,5),(65536,DEVICE_L2,8192,4)):
            header+=struct.pack('<IIQQQQQQ',1,flags,off,addr,addr,size,size,4096)
        elf=header.ljust(4096,b'\0')+self.text+_ro()+data+_tables()+self.user+_device_tables()
        layout=dict(TEXT=TEXT,RO=RO,DATA=DATA,TABLES=TABLES,USER=USER,VECTOR=VECTOR,
            exception_low=EX_LOW,exception_top=EX_TOP,exception_floor=EX_FLOOR,
            text_size=32768,user_size=8192,elf_size=73728,DEVICE_L2=DEVICE_L2,DEVICE_L3=DEVICE_L3,GICD=GICD,GICC=GICC)
        for task in range(2):
            self.task=task
            for name,value in dict(kernel_low=self.kfloor-512,kernel_top=self.kfloor-512+16384,
                    kernel_floor=self.kfloor,user_low=self.usp-4096,user_top=self.usp,
                    initial_kernel_sp=self.kfloor+self.h['stack_extent'],initial_user_sp=self.usp,
                    user_code=self.ucode,user_record=self.urecord,kernel_record=self.krecord).items():
                layout[self.prefix+'_'+name]=value
        manifest=dict(format=FORMAT,platform=PLATFORM,**self.h,labels=self.labels,fixups=self.fixups,
            layout=layout,controls=dict(CONTROLS),record=dict(RECORD),dispatch=dict(DISPATCH),operations=self.ops,stats=self.stats)
        return Artifact(bytes(elf),manifest,dict(self.stats))

    def statement(self,line,t):
        self.line=line;p=self.phase
        if p==0:
            if t!=['veyra-dispatch-boot','1']:self.fail('source edition')
        elif p==1:
            if t!=['platform',PLATFORM]:self.fail('platform')
        elif p in (2,3,4,5):
            key=('seed','nzcv','generation','stack_extent')[p-2]
            if len(t)!=2 or t[0]!=key:self.fail('expected '+key)
            v=self.number(t[1],{'seed':U64,'nzcv':15,'generation':65533,'stack_extent':15872}[key])
            if key=='generation' and v==0:self.fail('generation zero')
            if key=='stack_extent' and (v<64 or v%16):self.fail('kernel stack extent')
            self.h[key]=v
        elif p==6:
            if len(t)!=2 or t[0]!='probe' or t[1] not in PROBES:self.fail('probe')
            self.h['probe']=t[1]
        elif 7<=p<27:
            body,offset=divmod(p-7,5);self.task=body//2;kernel=bool(body%2)
            if offset==0:
                name=self.prefix+('_kernel' if kernel else '_user')
                if t!=['fn',name]:self.fail('expected '+name+' declaration')
                self.stats['source_body_entries']+=1
                if p==7:self.bootstrap()
                self.task=body//2;self.section='text' if kernel else 'user';self.pad(self.kentry if kernel else 1024*self.task)
            elif offset in (1,2,3):
                name=('frame','timer_irq' if kernel else 'syscall','return')[offset-1]
                if t!=[name]:self.fail('expected '+name)
                self.ops.append(dict(line=line,op=name,body=self.prefix+('_kernel' if kernel else '_user')))
                self.stats['source_operations_emitted']+=1
                if offset==1:(self.kernel_frame if kernel else self.user_frame)()
                elif offset==2:(self.timer_irq if kernel else self.syscall)()
                else:self.body_return(kernel)
            else:
                if t!=['end']:self.fail('expected end')
                if kernel:self.kernel_done()
        else:self.fail('trailing statement')
        self.phase+=1


def compile_source(text):
    emitter=_Emitter()
    for line,tokens in _Source(text,emitter.stats):emitter.statement(line,tokens)
    if emitter.phase!=27:emitter.fail('incomplete source')
    return emitter.finish()
