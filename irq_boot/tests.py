"""Independent R9 exact-image, timer IRQ and actual-QEMU regression gate.

Test expectations are derived from CONTRACT.md, without reading the R9 emitter
or checker implementations. Source semantics and observed machine transitions
are separate oracles; native mutations always supply actual altered bytes.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parent
REPO=ROOT.parent
sys.path.insert(0,str(REPO))
from irq_boot import admission,checker,emitter,oracle,run_qemu
from boot.run_qemu import _parse_trace

U64=(1<<64)-1
TEXT,RO,DATA,TABLES,USER=0x40200000,0x40204000,0x40205000,0x40206000,0x40209000
VECTOR=TEXT+12288
EX_TOP,EX_FLOOR,KERNEL_TOP,KERNEL_FLOOR=0x40304000,0x40300200,0x40308000,0x40304200
USER_LOW,USER_TOP=0x40308000,0x40309000
RX,RO_XN,RW_XN,USER_RX,USER_RW=0x0040000000000783,0x0060000000000783,0x0060000000000703,0x00200000000007c3,0x0060000000000743
CONTROLS=dict(mair=0x44,tcr=0x80a03020,ttbr0=TABLES,ttbr1=0,sctlr=0x30d80819,reset_sctlr=0x00c50838,cpacr=0)
RECORD=dict(size=512,sp=248,elr=256,spsr=264,esr=272,tpidr=280,tpidrro=288,
            generation=296,phase=304,count=312,token=320,entered=328,irq_id=272)
TEXT_LABELS=dict(entry=0,enable_write=48,after_enable=50,mmu_live=55,user_launch_setup=56,irq_setup=144,el0_entry=256,
    user_capture=384,kernel_entry=768,kernel_timer=936,kernel_unmask=959,kernel_resume_first=960,
    kernel_resume_body=961,kernel_ret=968,kernel_done=1024,kernel_capture=1120,
    user_return=1536,finish_validate=1792,user_fault=1984,report_return=2304,
    report_reject=2320,report_fault=2336,unexpected=2352,park=2384,code_end=2386,vector_base=3072)
USER_LABELS=dict(user_entry=0,user_svc=192,user_resume_first=193,user_resume_body=194,
                 user_ret=201,user_done=224,user_stop=225)
PROBES=("none","kernel_stale","kernel_bad_sp","kernel_bad_pc","kernel_bad_pstate",
    "kernel_bad_floor","kernel_bad_irq","user_stale","user_bad_sp","user_bad_pc","user_bad_pstate")
DEFAULTS=dict(seed=0x123456789abcdef0,nzcv=10,generation=7,stack_extent=15872,probe="none")
QEMU=None
RUN_QEMU=True
QEMU_OUTPUT=ROOT/"results"/"qemu"
ORACLE_KEYS=("status","exit_code","kernel_resumes","user_resumes","user_phase","kernel_phase",
    "user_token_generation","kernel_token_generation","user_record","kernel_record","kernel_entries",
    "user_canary","kernel_canary","initial_kernel_sp","irq_entries","irq_acknowledgements",
    "irq_deactivations","irq_id","timer_control")


def source(**kwargs):
    v=dict(DEFAULTS);v.update(kwargs)
    return ("veyra-irq-boot 1\nplatform a53-qemu-9.2-irq\n"
            f"seed {v['seed']}\nnzcv {v['nzcv']}\ngeneration {v['generation']}\n"
            f"stack_extent {v['stack_extent']}\nprobe {v['probe']}\n"
            "fn user\nframe\nsyscall\nreturn\nend\nfn kernel\nframe\ntimer_irq\nreturn\nend\n")


def fixture(**kwargs):
    v=dict(DEFAULTS);v.update(kwargs)
    text=source(**v)
    return text,emitter.compile_source(text),admission.ExpectedIRQ(**v)


def sha(data):return hashlib.sha256(data).hexdigest()
def pc(index):return TEXT+4*index


def offset(address):
    if TEXT<=address<TEXT+16384:return 4096+address-TEXT
    if USER<=address<USER+4096:return 40960+address-USER
    raise ValueError("not code")


def word(data,address):return struct.unpack_from("<I",data,offset(address))[0]


def patch(data,off,fmt,value):
    out=bytearray(data);struct.pack_into(fmt,out,off,value);return bytes(out)


def put_word(data,address,value):return patch(data,offset(address),"<I",value)
def put_u64(data,off,value):return patch(data,off,"<Q",value)


def field(data,address,name,value):
    shift={"rd":0,"rn":5,"rt2":10,"rm":16}[name]
    return put_word(data,address,(word(data,address)&~(31<<shift))|(value<<shift))


def immediate(data,address,value):
    return put_word(data,address,(word(data,address)&~(0xffff<<5))|(value<<5))


def branch(address,target):return 0x14000000|(((target-address)//4)&0x3ffffff)


def authority(value,path=()):
    if type(value) in (int,bool):yield path,value
    elif type(value) is dict:
        for key,child in value.items():
            if key not in ("operations","stats"):yield from authority(child,path+(key,))
    elif type(value) is list:
        for i,child in enumerate(value):yield from authority(child,path+(i,))


def replace(value,path,new):
    result=copy.deepcopy(value);at=result
    for key in path[:-1]:at=at[key]
    at[path[-1]]=new
    return result


def input_hashes():
    names=["irq_boot/CONTRACT.md","irq_boot/emitter.py","irq_boot/checker.py","irq_boot/admission.py",
        "irq_boot/oracle.py","irq_boot/run_qemu.py","irq_boot/tests.py","context_boot/run_qemu.py",
        "context_boot/checker.py","context_boot/emitter.py","boot/run_qemu.py","mmu_boot/run_qemu.py",
        "mmu_boot/emitter.py","spike/checker.py","user_boot/CONTRACT.md","user_boot/checker.py",
        "user_boot/emitter.py","user_boot/oracle.py"]
    return {name:sha((REPO/name).read_bytes()) for name in names}


class IRQTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text,cls.artifact,cls.expected=fixture()
        cls.elf,cls.manifest=cls.artifact.elf,cls.artifact.manifest
        cls.hashes=input_hashes()
        cls.shapes=[];cls.mutations=[];cls.native_cases=[];cls.positive_controls=[];cls.flow_mutations=[]
        cls.authority_counts=dict(float_rejections=0,bool_rejections=0,signed_integer_rejections=0)

    def reject(self,name,data=None,manifest=None,category="recipe"):
        data=self.elf if data is None else data
        m=self.manifest if manifest is None else manifest
        verdict=checker.verify_image(data,m)
        result=dict(name=name,category=category,elf_sha256=sha(data),accepted=verdict.get("accepted"),reasons=verdict.get("reasons",[]))
        type(self).mutations.append(result)
        self.assertIs(result["accepted"],False,result);self.assertTrue(result["reasons"],result)

    def accepted(self,art,expected):
        verdict=admission.verify_for_interface(art.elf,art.manifest,expected)
        self.assertIs(verdict.get("accepted"),True,verdict)
        self.assertEqual(len(art.elf),53248)
        for name,index in TEXT_LABELS.items():self.assertEqual(art.manifest["labels"][name],pc(index),name)
        for name,index in USER_LABELS.items():self.assertEqual(art.manifest["labels"][name],USER+4*index,name)
        self.assertEqual(art.manifest["record"],RECORD)
        self.assertEqual(art.manifest["controls"],CONTROLS)
        self.assertEqual(art.manifest["layout"],dict(TEXT=TEXT,RO=RO,DATA=DATA,TABLES=TABLES,USER=USER,VECTOR=VECTOR,
            exception_low=0x40300000,exception_top=EX_TOP,exception_floor=EX_FLOOR,
            kernel_low=0x40304000,kernel_top=KERNEL_TOP,kernel_floor=KERNEL_FLOOR,
            user_low=USER_LOW,user_top=USER_TOP,initial_kernel_sp=KERNEL_FLOOR+expected.stack_extent,
            initial_user_sp=USER_TOP,text_size=16384,user_size=4096,elf_size=53248,
            DEVICE_L2=0x4020a000,DEVICE_L3=0x4020b000,GICD=0x08000000,GICC=0x08010000))
        fixes=art.manifest["fixups"]
        self.assertEqual(len({f["site_va"] for f in fixes}),len(fixes))
        self.assertEqual(fixes,sorted(fixes,key=lambda f:f["site_va"]))
        code=checker.decode_bytes(art.elf[4096:20480],TEXT)+checker.decode_bytes(art.elf[40960:45056],USER)
        self.assertEqual({i.pc for i in code if i.op in ("b","b_cond")},{f["site_va"] for f in fixes})
        self.assertEqual((art.stats["source_stream_iterations"],art.stats["source_body_entries"],
                          art.stats["source_operations_emitted"]),(1,2,6))
        self.assertEqual((art.stats["fixup_count"],art.stats["patch_writes"]),(len(fixes),len(fixes)))
        self.assertTrue(all(v==1 for v in art.stats["source_line_visits"].values()))
        return verdict

    def test_all_nzcv_and_probe_shapes(self):
        seeds=(0,1,U64,0x8000000000000000,0x0123456789abcdef,0xa5a5a5a5a5a5a5a5)
        for flags in range(16):
            for probe in PROBES:
                text,art,expected=fixture(nzcv=flags,seed=seeds[flags%len(seeds)],probe=probe,
                    generation=(1,7,65534)[flags%3],stack_extent=(64,128,15872)[flags%3])
                with self.subTest(nzcv=flags,probe=probe):
                    self.accepted(art,expected)
                    type(self).shapes.append(dict(source_sha256=sha(text.encode()),elf_sha256=sha(art.elf),
                        nzcv=flags,probe=probe,generation=expected.generation,stack_extent=expected.stack_extent))

    def test_loaded_tables_dual_records_vectors_reports(self):
        self.accepted(self.artifact,self.expected)
        l1=[0]*512;l2=[0]*512;l3=[0]*512
        l1[0]=0x4020a003;l1[1]=0x40207003;l2[1]=0x40208003
        for i in range(4):l3[i]=(TEXT+i*4096)|RX
        for i in (4,6,7,8,10,11):l3[i]=(TEXT+i*4096)|RO_XN
        for i in (5,*range(256,264)):l3[i]=(TEXT+i*4096)|RW_XN
        l3[9]=USER|USER_RX;l3[264]=USER_LOW|USER_RW
        self.assertEqual(self.elf[28672:40960],struct.pack("<1536Q",*(l1+l2+l3)))
        d2=[0]*512;d3=[0]*512;d2[64]=0x4020b003
        d3[0]=0x0060000008000707;d3[16]=0x0060000008010707
        self.assertEqual(self.elf[45056:],struct.pack("<1024Q",*(d2+d3)))
        data=bytearray(4096)
        for base in (0,512):
            struct.pack_into("<Q",data,base+296,7);struct.pack_into("<Q",data,base+320,7)
        self.assertEqual(self.elf[24576:28672],bytes(data))
        ro=bytearray(4096)
        for i,name in enumerate(("RETURN","REJECT","FAULT","UNEXPECTED")):
            message=("VEYRA-R9 "+name+"\n").encode();ro[32*i:32*i+len(message)]=message
            struct.pack_into("<QQ",ro,192+16*i,0x20026,i)
        self.assertEqual(self.elf[20480:24576],bytes(ro))
        for slot in range(16):
            address=pc(3072+32*slot)
            target=pc(1120 if slot==1 else 256 if slot==8 else 2352)
            self.assertEqual(word(self.elf,address),branch(address,target))
            self.assertTrue(all(word(self.elf,address+4*i)==0xd503201f for i in range(1,32)))
        self.assertTrue(all(word(self.elf,pc(i))==0xd503201f for i in range(3584,4096)))
        self.assertTrue(all(word(self.elf,USER+4*i)==0xd503201f for i in range(226,1024)))

    def test_one_forward_scan_two_bodies_no_subprocess(self):
        original=io.StringIO;seen=dict(iterations=0,lines=0)
        class ForwardOnly:
            def __init__(self,text):self.stream=original(text)
            def __iter__(self):
                seen["iterations"]+=1
                if seen["iterations"]!=1:raise AssertionError("source replay")
                for line in self.stream:seen["lines"]+=1;yield line
            def seek(self,*args):raise AssertionError("source seek")
            def read(self,*args):raise AssertionError("bulk source read")
            def readline(self,*args):raise AssertionError("source replay")
        with mock.patch.object(io,"StringIO",ForwardOnly), \
             mock.patch.object(subprocess,"run",side_effect=AssertionError("production subprocess")), \
             mock.patch.object(subprocess,"Popen",side_effect=AssertionError("production subprocess")):
            art=emitter.compile_source(self.text)
        self.assertEqual(art.elf,self.elf)
        self.assertEqual(seen,dict(iterations=1,lines=len(self.text.splitlines())))
        self.assertEqual(art.stats["source_lines"],seen["lines"])

    def test_source_order_bounds_lines_and_budgets(self):
        for text in (source(seed=U64+1),source(seed=-1),source(nzcv=16),source(nzcv=-1),
             source(generation=0),source(generation=65535),source(stack_extent=48),source(stack_extent=65),
             source(stack_extent=15888),source(probe="irq"),self.text.replace("frame\nsyscall","syscall\nframe"),
             self.text.replace("fn kernel","fn user"),self.text.replace("frame\ntimer_irq","timer_irq\nframe"),
             self.text+"return\n",self.text.replace("\n","\r"),self.text.replace("\n","\u2028"),
             "\n"*16384+self.text,"#"+"x"*16384+"\n"+self.text,("#"+"x"*16000+"\n")*66+self.text):
            with self.subTest(text=text[:70]):
                with self.assertRaises((ValueError,TypeError)):emitter.compile_source(text)
        for text in (self.text.replace("\n","\r\n"),"# comment\n\n"+self.text,
                     self.text.replace("seed "+str(DEFAULTS["seed"]),"seed 0x123456789abcdef0")):
            self.assertEqual(emitter.compile_source(text).elf,self.elf)

    def test_container_and_mapping_mutations(self):
        for name,off,value in (("entry",24,TEXT+4),("phoff",32,72),("sections",40,4096),
              ("code_alias",88,USER),("code_file_size",96,16388),("code_mem_tail",104,20480),
              ("code_align",112,8),("record_physical_alias",200,TEXT),("table_mem_tail",272,16384),
              ("user_physical_alias",312,TEXT),("user_file_size",320,4092),("user_mem_tail",328,8192),
              ("device_table_alias",368,TEXT),("device_table_size",376,4096),("device_table_mem_tail",384,12288)):
            self.reject(name,put_u64(self.elf,off,value),category="container")
        self.reject("elf_trailing",self.elf+b"\0",category="container")
        self.reject("elf_truncated",self.elf[:-1],category="container")
        self.reject("header_padding",patch(self.elf,401,"<B",1),category="container")
        for page,index in ((0,0),(0,1),(0,2),(1,0),(1,1),(1,2)):
            at=28672+4096*page+8*index;old=struct.unpack_from("<Q",self.elf,at)[0]
            self.reject(f"table_parent_{page}_{index}",put_u64(self.elf,at,0 if old else TABLES|3),category="mapping")
        for index in (*range(12),*range(256,265)):
            at=36864+8*index;old=struct.unpack_from("<Q",self.elf,at)[0]
            for bit in (1,2,6,7,8,10,11,53,54):
                self.reject(f"leaf_{index}_bit_{bit}",put_u64(self.elf,at,old^(1<<bit)),category="mapping")
        for index in (12,255,265,511):
            self.reject(f"extra_alias_{index}",put_u64(self.elf,36864+8*index,TEXT|USER_RW),category="mapping")

    def test_controls_user_entry_and_privileged_return_mutations(self):
        for i in (0,4,12,13,14,15,26,31,36,37,38,39,40,41,42,43,48,49,57,60,62,1024,1025):
            self.reject(f"missing_control_{i}",put_word(self.elf,pc(i),0xd503201f),category="context")
        for i in (19,20,22,27,32,44,55,58,61):
            self.reject(f"wrong_context_literal_{i}",put_word(self.elf,pc(i),word(self.elf,pc(i))^(1<<5)),category="context")
        for name in ("launch_user","enter_kernel_eret","kernel_resume_eret","user_resume_eret"):
            self.reject(name+"_RET",put_word(self.elf,self.manifest["labels"][name],0xd65f03c0),category="context")
        self.reject("user_SVC_wrong_immediate",put_word(self.elf,USER+192*4,0xd4000ee1),category="context")
        self.reject("kernel_SVC_wrong_origin",put_word(self.elf,pc(959),0xd4001101),category="context")
        self.reject("EL1t_direct_SP_EL0",put_word(self.elf,pc(961),0xd5184109),category="context")
        self.reject("EL0_privileged_SP_EL0",put_word(self.elf,USER+194*4,0xd5384109),category="context")
        self.reject("EL0_privileged_TPIDRRO_write",put_word(self.elf,USER+195*4,0xd51bd06a),category="context")

    def test_device_roles_timer_setup_and_irq_width_mutations(self):
        for page,index in ((0,0),(0,64),(0,65),(1,0),(1,16),(1,17)):
            at=45056+4096*page+8*index;old=struct.unpack_from("<Q",self.elf,at)[0]
            self.reject(f"device_table_{page}_{index}",put_u64(self.elf,at,0 if old else 0x08000000|RW_XN),category="device_mapping")
        for index in (0,16):
            at=49152+8*index;old=struct.unpack_from("<Q",self.elf,at)[0]
            for bit in (1,2,6,7,8,9,10,53,54):
                self.reject(f"device_leaf_{index}_bit_{bit}",put_u64(self.elf,at,old^(1<<bit)),category="device_mapping")
        code=checker.decode_bytes(self.elf[4096:20480],TEXT)
        for ins in code:
            if ins.op in ("str","ldr") and ins.width==32:
                self.reject(f"device_width_{ins.pc:x}",put_word(self.elf,ins.pc,ins.word^(1<<30)),category="device")
                self.reject(f"device_offset_{ins.pc:x}",put_word(self.elf,ins.pc,ins.word^(1<<10)),category="device")
                self.reject(f"device_base_{ins.pc:x}",field(self.elf,ins.pc,"rn",0),category="device")
        for i in (144,145,151,152,155,156,157,160,161,163,164,167,169,170,171,172,
                  936,938,939,940,941,942,947,959):
            self.reject(f"missing_irq_recipe_{i}",put_word(self.elf,pc(i),0xd503201f),category="irq")
        self.reject("unmask_wrong_class",put_word(self.elf,pc(959),0xd50344ff),category="irq")
        self.reject("sync_instead_of_irq",put_word(self.elf,pc(959),0xd4000ee1),category="irq")
        self.reject("missing_NZCV_restore",put_word(self.elf,pc(947),0xd503201f),category="irq")

    def test_raw_copy_consume_and_restore_mutations(self):
        labels=self.manifest["labels"]
        for start in (256,1120):
            for i in range(start+1,start+16):
                self.reject(f"raw_wrong_gpr_{i}",field(self.elf,pc(i),"rd",31),category="save")
                self.reject(f"raw_overlap_{i}",put_word(self.elf,pc(i),word(self.elf,pc(i))^(1<<15)),category="save")
            self.reject(f"missing_raw_lr_{start}",field(self.elf,pc(start+16),"rd",31),category="save")
            for i in range(start+17,start+29,2):
                self.reject(f"raw_system_destination_{i}",field(self.elf,pc(i),"rd",10),category="save")
        code=checker.decode_bytes(self.elf[4096:20480],TEXT)
        for ins in code:
            if ins.op=="stp" and ins.rn==0 and (pc(384)<=ins.pc<pc(768) or pc(1120)<=ins.pc<pc(1536)):
                self.reject(f"copy_wrong_record_{ins.pc:x}",field(self.elf,ins.pc,"rn",3),category="copy")
        for prefix in ("user","kernel"):
            for delta in (0,8,16):
                address=labels[prefix+"_consume"]+delta
                self.reject(f"{prefix}_missing_consume_{delta}",put_word(self.elf,address,0xd503201f),category="linearity")
            for delta in range(0,40,8):
                address=labels[prefix+"_restore"]+delta
                self.reject(f"{prefix}_wrong_restore_field_{delta}",put_word(self.elf,address,word(self.elf,address)^(1<<10)),category="restore")
            base=labels[prefix+"_restore"]+44
            for i in range(15):
                address=base+4*i
                self.reject(f"{prefix}_wrong_gpr_restore_{i}",put_word(self.elf,address,word(self.elf,address)^(1<<15)),category="restore")
            self.reject(prefix+"_restore_base_clobber",field(self.elf,base,"rd",30),category="restore")
        self.reject("entered_commit_missing",put_word(self.elf,labels["kernel_enter_commit"],0xd503201f),category="linearity")
        for fix in self.manifest["fixups"]:
            if fix["kind"]=="branch19":
                address=fix["site_va"];m=copy.deepcopy(self.manifest)
                m["fixups"]=[r for r in m["fixups"] if r["site_va"]!=address]
                self.reject(f"removed_guard_and_metadata_{address:x}",put_word(self.elf,address,0xd503201f),m,"linearity")

    def test_records_vectors_and_data_boundaries(self):
        for base in (0,512):
            for off in (0,224,248,256,264,272,280,288,296,304,312,320,328,504):
                at=24576+base+off;old=struct.unpack_from("<Q",self.elf,at)[0]
                self.reject(f"initial_record_{base}_{off}",put_u64(self.elf,at,old^1),category="initialization")
        self.reject("unexplained_data",put_u64(self.elf,24576+4088,1),category="initialization")
        for slot in range(16):
            address=pc(3072+32*slot)
            target=pc(256 if slot==0 else 1120 if slot==8 else 256)
            self.reject(f"wrong_vector_origin_{slot}",put_word(self.elf,address,branch(address,target)),category="vector")
        for address in (pc(960),pc(961),pc(962),pc(963),pc(964),pc(965),pc(966),pc(967),pc(968),
                        USER+4*193,USER+4*194,USER+4*195,USER+4*196,USER+4*199,USER+4*200,USER+4*201):
            self.reject(f"missing_body_restore_{address:x}",put_word(self.elf,address,0 if address in (pc(960),USER+4*193) else 0xd503201f),category="restore")
        self.reject("report_wrong_syscall",immediate(self.elf,pc(2307),5),category="report")
        self.reject("report_message_truncated",patch(self.elf,20480,"<B",0),category="report")

    def test_decoded_record_flow_rejects_without_template_matching(self):
        verdict=checker.verify_image(self.elf,self.manifest)
        self.assertIs(verdict.get("accepted"),True,verdict)
        labels=copy.deepcopy(verdict["labels"])
        code=checker.decode_bytes(self.elf[4096:20480],TEXT)+checker.decode_bytes(self.elf[40960:45056],USER)
        checker._record_flow(code,labels,self.manifest)
        copy_ins=next(i for i in code if pc(1120)<=i.pc<pc(1536) and i.op=="stp" and i.rn==0)
        raw_swap=put_word(self.elf,pc(257),(word(self.elf,pc(257))&~(31|(31<<10)))|1)
        kernel_swap=put_word(self.elf,pc(1121),(word(self.elf,pc(1121))&~(31|(31<<10)))|1)
        mutants=(
            ("flow_user_raw_gpr_swap",raw_swap),
            ("flow_kernel_raw_gpr_swap",kernel_swap),
            ("flow_removed_user_empty_guard",put_word(self.elf,labels["user_capture"]+16,0xd503201f)),
            ("flow_count_zero_substituted_for_empty_phase",put_word(self.elf,labels["user_capture"]+8,
                (word(self.elf,labels["user_capture"]+8)&~(4095<<10))|(39<<10))),
            ("flow_kernel_copy_into_user_record",field(self.elf,copy_ins.pc,"rn",3)),
            ("flow_missing_kernel_token_consume",put_word(self.elf,labels["kernel_consume"],0xd503201f)),
            ("flow_missing_user_token_consume",put_word(self.elf,labels["user_consume"],0xd503201f)),
            ("flow_user_restore_wrong_base",put_word(self.elf,labels["user_restore"]+40,0xaa0303fe)),
            ("flow_user_SP_from_wrong_register",put_word(self.elf,labels["user_restore"]+4,
                (word(self.elf,labels["user_restore"]+4)&~31)|2)),
            ("flow_kernel_lr_from_sp_field",put_word(self.elf,labels["kernel_restore"]+104,
                (word(self.elf,labels["kernel_restore"]+104)&~(4095<<10))|(31<<10))),
        )
        cases=[]
        for name,data in mutants:
            with self.subTest(name=name):
                with self.assertRaises(checker.Rejected) as rejected:
                    checker._record_flow(checker.decode_bytes(data[4096:20480],TEXT)+checker.decode_bytes(data[40960:45056],USER),labels,self.manifest)
                cases.append(dict(name=name,reason=str(rejected.exception),elf_sha256=sha(data)))
                self.reject(name,data,category="decoded_record_flow")
        type(self).positive_controls.append(dict(name="independent_decoded_record_flow_mutations",rejections=len(cases),cases=cases))

    def test_manifest_exact_types_and_external_pin(self):
        cls=type(self)
        for path,value in authority(self.manifest):
            if type(value) is int:
                self.assertIs(checker.verify_image(self.elf,replace(self.manifest,path,float(value))).get("accepted"),False,path)
                cls.authority_counts["float_rejections"]+=1
                if value in (0,1):
                    self.assertIs(checker.verify_image(self.elf,replace(self.manifest,path,bool(value))).get("accepted"),False,path)
                    cls.authority_counts["bool_rejections"]+=1
            else:
                self.assertIs(checker.verify_image(self.elf,replace(self.manifest,path,int(value))).get("accepted"),False,path)
                cls.authority_counts["signed_integer_rejections"]+=1
        for key in self.manifest:
            if key not in ("operations","stats"):
                m=copy.deepcopy(self.manifest);del m[key]
                self.assertIs(checker.verify_image(self.elf,m).get("accepted"),False,key)
        m=copy.deepcopy(self.manifest);m["trusted_context"]={"accepted":True}
        self.assertIs(checker.verify_image(self.elf,m).get("accepted"),False)
        m=copy.deepcopy(self.manifest);m["stats"]={"passed":True};m["operations"]="ignored diagnostic text"
        self.assertIs(admission.verify_for_interface(self.elf,m,self.expected).get("accepted"),True)
        for values in (dict(seed=1),dict(nzcv=0),dict(generation=8),dict(stack_extent=64),dict(probe="user_stale")):
            changed=dict(DEFAULTS);changed.update(values)
            self.assertIs(admission.verify_for_interface(self.elf,self.manifest,admission.ExpectedIRQ(**changed)).get("accepted"),False)
        for key in ("seed","nzcv","generation","stack_extent"):
            expected=copy.deepcopy(self.expected);object.__setattr__(expected,key,float(getattr(expected,key)))
            with self.assertRaises((TypeError,ValueError)):
                admission.verify_for_interface(self.elf,self.manifest,expected)

    def test_irq_flow_rejects_without_recipe_matching(self):
        verdict=checker.verify_image(self.elf,self.manifest)
        self.assertIs(verdict.get("accepted"),True,verdict)
        labels=copy.deepcopy(verdict["labels"])
        nop=0xd503201f
        points={
            "raw_wrong_gpr":(("kernel_capture",4,(word(self.elf,labels["kernel_capture"]+4)&~31)|1),),
            "stale_ESR_as_IRQ":(("irq_ack",0,0xd5385209),),
            "IAR_wrong_address":(("irq_ack",0,0xb9401129),),
            "IAR_wrong_width":(("irq_ack",0,0xf9400529),),
            "omit_timer_disable":(("irq_disable",0,nop),),
            "nonzero_timer_disable":(("irq_disable",0,0xd51be221),),
            "omit_disable_guard":(("irq_disable",16,nop),),
            "omit_disable_DSB":(("irq_disable",20,nop),),
            "omit_EOI":(("irq_eoi",0,nop),),
            "wrong_EOI_id":(("irq_eoi",0,0xb900113f),),
            "duplicate_EOI":(("irq_eoi",4,0xb900112a),),
            "EOI_before_disable":(("irq_disable",0,0xb900112a),("irq_eoi",0,0xd51be23f)),
            "omit_EOI_DSB":(("irq_eoi",4,nop),),
            "omit_EOI_ISB":(("irq_eoi",8,nop),),
            "wrong_restore_SP":(("kernel_restore",0,
                (word(self.elf,labels["kernel_restore"])&~(4095<<10))|(32<<10)),),
        }
        code=lambda data:checker.decode_bytes(data[4096:20480],TEXT)+checker.decode_bytes(data[40960:45056],USER)
        checker._record_flow(code(self.elf),labels,self.manifest)
        for name,edits in points.items():
            data=self.elf
            for label,delta,value in edits:data=put_word(data,labels[label]+delta,value)
            with self.subTest(name=name):
                with self.assertRaises(checker.Rejected) as rejected:
                    checker._record_flow(code(data),labels,self.manifest)
                type(self).flow_mutations.append(dict(name=name,reason=str(rejected.exception),elf_sha256=sha(data)))
                self.reject("flow_"+name,data,category="irq_record_flow")
        _,negative,_=fixture(probe="kernel_stale")
        negative_verdict=checker.verify_image(negative.elf,negative.manifest)
        self.assertIs(negative_verdict.get("accepted"),True,negative_verdict)
        negative_labels=copy.deepcopy(negative_verdict["labels"])
        address=negative_labels["irq_disable"]
        data=put_word(negative.elf,address,branch(address,negative_labels["report_reject"]))
        with self.assertRaises(checker.Rejected) as rejected:
            checker._record_flow(code(data),negative_labels,negative.manifest)
        type(self).flow_mutations.append(dict(name="negative_probe_early_reject_leaves_active_IRQ",
            reason=str(rejected.exception),elf_sha256=sha(data)))
        self.reject("negative_probe_early_reject_leaves_active_IRQ",data,negative.manifest,category="irq_record_flow")

    def test_capstone_all_words_and_context_encodings(self):
        try:import capstone
        except ImportError:self.skipTest("Capstone unavailable; independent decode omitted")
        decoder=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
        decoded=list(decoder.disasm(self.elf[4096:20480],TEXT))+list(decoder.disasm(self.elf[40960:45056],USER))
        self.assertEqual(len(decoded),5120)
        mapping={i.address:i for i in decoded}
        fixtures={pc(58):("msr","sp_el0, x9"),pc(61):("msr","elr_el1, x9"),pc(63):("msr","spsr_el1, x9"),
            pc(959):("msr","daifclr, #2"),USER+192*4:("svc","#0x88"),USER+224*4:("svc","#0x89"),
            USER+194*4:("mrs","x9, tpidr_el0"),USER+195*4:("mrs","x10, tpidrro_el0"),
            pc(1024):("msr","daifset, #0xf"),pc(1025):("msr","spsel, #1")}
        fixtures.update({pc(144):("msr","cntp_ctl_el0, xzr"),pc(936):("msr","cntp_cval_el0, xzr"),
            pc(938):("msr","cntp_ctl_el0, x9"),pc(940):("mrs","x9, cntp_ctl_el0"),
            self.manifest["labels"]["irq_ack"]:("ldr","w9, [x9, #0xc]"),
            self.manifest["labels"]["irq_eoi"]:("str","w10, [x9, #0x10]")})
        for name in ("launch_user","enter_kernel_eret","kernel_resume_eret","user_resume_eret"):
            fixtures[self.manifest["labels"][name]]=("eret","")
        for at,wanted in fixtures.items():self.assertEqual((mapping[at].mnemonic,mapping[at].op_str),wanted,at)
        type(self).positive_controls.append(dict(name="capstone_dual_context_and_vectors",version=capstone.__version__,instructions=5120))

    def test_source_oracle_separation_and_record_phases(self):
        with mock.patch.object(emitter,"compile_source",side_effect=AssertionError("oracle called emitter")), \
             mock.patch.object(checker,"verify_image",side_effect=AssertionError("oracle called checker")):
            for probe in PROBES:
                ref=oracle.evaluate(source(probe=probe));self.assertTrue(set(ORACLE_KEYS)<=set(ref))
                for prefix in ("user","kernel"):
                    data=bytes.fromhex(ref[prefix+"_record"]);self.assertEqual(len(data),512)
                    self.assertEqual(struct.unpack_from("<Q",data,304)[0],ref[prefix+"_phase"])
                    self.assertEqual(struct.unpack_from("<Q",data,312)[0],ref[prefix+"_resumes"])
                self.assertEqual(ref["user_canary"],[DEFAULTS["seed"]^0xa5a5a5a5a5a5a5a5]*6)
                self.assertEqual(ref["kernel_entries"],1)
                self.assertEqual((ref["irq_entries"],ref["irq_acknowledgements"],ref["irq_deactivations"]),(1,1,1))

    def test_admission_precedes_outputs_and_subprocesses(self):
        bad=put_word(self.elf,self.manifest["labels"]["user_consume"],0xd503201f)
        _,_,wrong=fixture(seed=1)
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(subprocess,"run",side_effect=AssertionError("unadmitted subprocess")), \
                 mock.patch.object(subprocess,"Popen",side_effect=AssertionError("unadmitted subprocess")):
                for data,pin in ((bad,self.expected),(self.elf,wrong),(self.elf,None)):
                    destination=Path(tmp)/"run"
                    with self.assertRaises((ValueError,TypeError)):
                        run_qemu.execute(data,self.manifest,expected_interface=pin,qemu=QEMU or "/missing",output_dir=destination)
                    self.assertFalse(destination.exists())

    def native_case(self,name,**kwargs):
        text,art,expected=fixture(**kwargs)
        reference=oracle.evaluate(text)
        result=run_qemu.execute(art.elf,art.manifest,expected_interface=expected,qemu=QEMU,
            output_dir=QEMU_OUTPUT/f"{len(type(self).native_cases):03d}_{name}")
        for key in ORACLE_KEYS:self.assertEqual(result[key],reference[key],(name,key))
        trace=result["trace"]
        self.assertTrue(all(trace.get(k) is True for k in ("path_verified","context_verified","memory_verified","permissions_verified","irq_verified")))
        self.assertEqual(trace["controls"],{k:CONTROLS[k] for k in ("sctlr","mair","tcr","ttbr0","ttbr1")})
        self.assertEqual(len(trace["kernel_resumed"]),reference["kernel_resumes"])
        self.assertEqual(len(trace["user_resumed"]),reference["user_resumes"])
        self.assertTrue(trace["memory_events"])
        self.assertTrue(all(e["completed"] for e in trace["memory_events"]))
        self.assertEqual(len(trace["irq"]),1)
        self.assertEqual(trace["irq"][0]["inherited_esr"],0x56000088)
        self.assertTrue(trace["device_events"])
        type(self).native_cases.append(dict(name=name,source_sha256=sha(text.encode()),reference=reference,execution=result))
        return art,expected,result

    def test_qemu_nzcv_register_patterns_and_untrusted_user_floor(self):
        if not RUN_QEMU:self.skipTest("actual QEMU explicitly omitted")
        for nzcv in range(16):
            self.native_case(f"flags_{nzcv}",nzcv=nzcv,seed=(0,U64,1<<63,DEFAULTS["seed"])[nzcv%4],
                generation=(1,7,65534)[nzcv%3],stack_extent=(64,128,15872)[nzcv%3])
        for name,seed in (("user_x28_zero",0x1d1d1d1d1d1d1d1d),("user_x28_u64",U64^0x1d1d1d1d1d1d1d1d),
                          ("user_x28_kernel_floor",KERNEL_FLOOR^0x1d1d1d1d1d1d1d1d),("other_seed",0xdeadbeefcafebabe)):
            self.native_case(name,seed=seed,stack_extent=64)

    def test_qemu_invalid_stale_and_wrong_irq_record_paths(self):
        if not RUN_QEMU:self.skipTest("actual QEMU explicitly omitted")
        for probe in PROBES[1:]:
            for generation,nzcv,extent,seed in ((1,0,64,0),(65534,15,15872,U64)):
                self.native_case(f"{probe}_{generation}",probe=probe,generation=generation,nzcv=nzcv,stack_extent=extent,seed=seed)

    def test_qemu_observer_rejects_forged_dual_context_trace(self):
        if not RUN_QEMU:self.skipTest("actual QEMU explicitly omitted")
        art,expected,result=self.native_case("observer_reference")
        records=_parse_trace(Path(result["trace"]["path"]).read_text())
        verdict=admission.verify_for_interface(art.elf,art.manifest,expected)
        labels=verdict["labels"]
        mutations=(("user_entry","X00"),("user_resume_first","X28"),("user_resume_first","PSTATE"),
            ("kernel_resume_first","X00"),("kernel_resume_first","X28"),("kernel_resume_first","SP"),
            ("user_raw_saved","X09"),("kernel_raw_saved","SP"),("user_restore","PC"),("kernel_restore","PC"))
        for label,key in mutations:
            mutant=copy.deepcopy(records);at=next(r for r in mutant if r["PC"]==labels[label])
            at[key]^=16 if key in ("SP","PC") else 1
            with self.subTest(label=label,key=key):
                with self.assertRaises(ValueError):run_qemu._inspect_trace(mutant,expected,verdict,art.elf)
        for mutant in (records[:-1],[]):
            with self.assertRaises(ValueError):run_qemu._inspect_trace(mutant,expected,verdict,art.elf)
        # Alter real records; never insert a synthetic IRQ into a normal trace.
        irq_index=next(i for i,r in enumerate(records) if r["PC"]==VECTOR+0x80)
        irq_probes=[]
        for key,value in (("PC",VECTOR),("SP",EX_TOP-16),("PSTATE",0x345),("X00",0)):
            mutant=copy.deepcopy(records);mutant[irq_index][key]=value
            irq_probes.append(("irq_entry_"+key,mutant))
        for name,label,delta,key,value in (
            ("IAR_wrong_INTID","irq_ack",4,"X09",31),
            ("IAR_not_zero_extended","irq_ack",4,"X09",(1<<32)|30),
            ("saved_ELR_wrong_boundary","kernel_capture",80,"X09",pc(961)),
            ("saved_SPSR_wrong_I","kernel_capture",88,"X09",((expected.nzcv^15)<<28)|0x3c4),
            ("disable_readback_still_enabled","irq_disable",12,"X09",5),
            ("EOI_wrong_saved_INTID","irq_eoi",0,"X10",31)):
            mutant=copy.deepcopy(records)
            entry=next(r for r in mutant if r["PC"]==labels[label]+delta);entry[key]=value
            irq_probes.append((name,mutant))
        mutant=copy.deepcopy(records);del mutant[irq_index-1]
        irq_probes.append(("missing_completed_unmask",mutant))
        mutant=copy.deepcopy(records);del mutant[irq_index]
        irq_probes.append(("missing_IRQ_vector_record",mutant))
        for name,mutant in irq_probes:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):run_qemu._inspect_trace(mutant,expected,verdict,art.elf)
        type(self).positive_controls.append(dict(name="observer_rejects_forged_context_IRQ_device_and_truncation",
            rejections=12+len(irq_probes),irq_cases=[name for name,_ in irq_probes]))

    def test_z_inputs_unchanged(self):self.assertEqual(input_hashes(),type(self).hashes)


def main(argv=None):
    global QEMU,QEMU_OUTPUT,RUN_QEMU
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu",type=Path);parser.add_argument("--without-qemu",action="store_true")
    parser.add_argument("--json",type=Path,default=ROOT/"results"/"summary.json")
    parser.add_argument("--log",type=Path,default=ROOT/"results"/"tests.log")
    args=parser.parse_args(argv)
    if args.qemu is None and not args.without_qemu:parser.error("--qemu required; --without-qemu records omitted execution")
    QEMU,RUN_QEMU=args.qemu,not args.without_qemu
    QEMU_OUTPUT=args.json.parent/(args.json.stem+"_qemu")
    if RUN_QEMU and QEMU_OUTPUT.exists() and any(QEMU_OUTPUT.iterdir()):parser.error("execution output directory must be new or empty")
    args.log.parent.mkdir(parents=True,exist_ok=True)
    with args.log.open("w") as log:
        result=unittest.TextTestRunner(stream=log,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(IRQTests))
    cls=IRQTests
    failures=[dict(test=str(t),traceback=s) for t,s in result.failures+result.errors]
    skipped=[dict(test=str(t),reason=s) for t,s in result.skipped]
    outcomes={}
    for case in getattr(cls,"native_cases",[]):
        key=case["execution"]["expected_interface"]["probe"];outcomes[key]=outcomes.get(key,0)+1
    full=result.wasSuccessful() and RUN_QEMU and not skipped
    report=dict(status="passed" if result.wasSuccessful() else "failed",full_gate=full,qemu_requested=RUN_QEMU,
        unit_tests=result.testsRun,failures=failures,skipped=skipped,implementation_sha256=input_hashes(),
        source_shapes=len(getattr(cls,"shapes",[])),compiled_shapes=getattr(cls,"shapes",[]),
        mutation_count=len(getattr(cls,"mutations",[])),mutations=getattr(cls,"mutations",[]),
        authority_type_regressions=getattr(cls,"authority_counts",{}),positive_controls=getattr(cls,"positive_controls",[]),
        flow_mutations=getattr(cls,"flow_mutations",[]),flow_mutation_count=len(getattr(cls,"flow_mutations",[])),
        qemu_execution_cases=len(getattr(cls,"native_cases",[])),qemu_cases=getattr(cls,"native_cases",[]),outcomes=outcomes,
        scope="closed single-CPU controlled GICv2 physical timer IRQ with dual user/kernel records",
        limitations=["Reconstructed memory comes from completed decoded instructions and actual registers, not separate hardware readback.",
            "No arbitrary preemption, nested IRQ, scheduler, migration, SMP, dynamic mapping, DMA or physical cache/timing claim.",
            "Tokens are serialized by the one-CPU masked adapter; no concurrent atomicity theorem.",
            "The named cold loader, ISA model, decoders/checkers, trace observer and semihost primitives remain trusted.",
            "Finite execution and mutation evidence is not a general soundness or source-preservation theorem."])
    args.json.parent.mkdir(parents=True,exist_ok=True);args.json.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({k:report[k] for k in ("status","full_gate","unit_tests","source_shapes","mutation_count","qemu_execution_cases","outcomes")},indent=2))
    if failures:print("Failure details: "+str(args.log))
    return 0 if result.wasSuccessful() and (full or not RUN_QEMU) else 1


if __name__=="__main__":raise SystemExit(main())
