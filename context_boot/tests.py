"""Independent R7 continuation image, mutation and actual-QEMU gate.

Derived from the frozen contract without reading the new emitter/checker source.
The source evaluator and actual register/memory observations are separate oracles.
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

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
sys.path.insert(0,str(REPO))
from context_boot import admission,checker,emitter,oracle,run_qemu
from boot.run_qemu import _parse_trace

U64=(1<<64)-1
TEXT,RO,DATA,TABLES=0x40200000,0x40202000,0x40203000,0x40204000
VECTOR=TEXT+4096
EX_TOP,EX_FLOOR,TASK_TOP,TASK_FLOOR=0x40304000,0x40300200,0x40308000,0x40304200
RX,RO_XN,RW_XN=0x0040000000000783,0x0060000000000783,0x0060000000000703
CONTROLS=dict(mair=0x44,tcr=0x80a03020,ttbr0=TABLES,ttbr1=0,sctlr=0x30d80819,reset_sctlr=0x00c50838,cpacr=0)
RECORD=dict(size=512,sp=248,elr=256,spsr=264,esr=272,tpidr=280,tpidrro=288,
            generation=296,phase=304,count=312,token=320)
LABELS=dict(entry=0,task_done=128,task_entry=256,svc=447,resume_first=448,resume_body=449,task_ret=456,
            context_entry=512,report_return=896,report_reject=905,unexpected=915,report_exception=920,
            park=929,code_end=931,vector_base=1024,enable_write=48,after_enable=50,mmu_live=55,
            launch_eret=68,raw_saved=541,record_publish=600,clobber=601,probe=641,validate=646,
            consume=694,restore=699,eret_resume=727)
PROBES=("none","stale","duplicate","bad_sp","bad_pc","bad_pstate","bad_floor")
DEFAULTS=dict(seed=0x123456789abcdef0,nzcv=10,generation=7,stack_extent=15872,probe="none")
QEMU=None
RUN_QEMU=True
QEMU_OUTPUT=ROOT/"results"/"qemu"


def source(**kwargs):
    v=dict(DEFAULTS);v.update(kwargs)
    return ("veyra-context-boot 1\nplatform a53-qemu-9.2-context\n"
            f"seed {v['seed']}\nnzcv {v['nzcv']}\ngeneration {v['generation']}\n"
            f"stack_extent {v['stack_extent']}\nprobe {v['probe']}\nfn task\nframe\nsuspend\nreturn\nend\n")


def fixture(**kwargs):
    v=dict(DEFAULTS);v.update(kwargs)
    text=source(**v)
    return text,emitter.compile_source(text),admission.ExpectedContext(**v)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pc(i):
    return TEXT+4*i


def word(data,i):
    return struct.unpack_from("<I",data,4096+4*i)[0]


def patch(data,off,fmt,value):
    out=bytearray(data);struct.pack_into(fmt,out,off,value);return bytes(out)


def put_word(data,i,value):
    return patch(data,4096+4*i,"<I",value)


def put_u64(data,off,value):
    return patch(data,off,"<Q",value)


def field(data,i,name,value):
    shift={"rd":0,"rn":5,"rt2":10,"rm":16}[name]
    return put_word(data,i,(word(data,i)&~(31<<shift))|(value<<shift))


def immediate(data,i,value):
    return put_word(data,i,(word(data,i)&~(0xffff<<5))|(value<<5))


def branch(i,target):
    return 0x14000000|((target-i)&0x3ffffff)


def authority(value,path=()):
    if type(value) in (int,bool):
        yield path,value
    elif type(value) is dict:
        for key,child in value.items():
            if key not in ("operations","stats"):
                yield from authority(child,path+(key,))
    elif type(value) is list:
        for i,child in enumerate(value):
            yield from authority(child,path+(i,))


def replace(value,path,new):
    result=copy.deepcopy(value);at=result
    for key in path[:-1]:at=at[key]
    at[path[-1]]=new
    return result


def input_hashes():
    names=["context_boot/CONTRACT.md","context_boot/emitter.py","context_boot/checker.py",
           "context_boot/admission.py","context_boot/oracle.py","context_boot/run_qemu.py",
           "context_boot/tests.py","boot/run_qemu.py","mmu_boot/run_qemu.py","spike/checker.py"]
    return {name:sha((REPO/name).read_bytes()) for name in names}


class ContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text,cls.artifact,cls.expected=fixture()
        cls.elf,cls.manifest=cls.artifact.elf,cls.artifact.manifest
        cls.hashes=input_hashes()
        cls.shapes=[];cls.mutations=[];cls.native_cases=[];cls.positive_controls=[]
        cls.authority_counts=dict(float_rejections=0,bool_rejections=0,signed_integer_rejections=0)

    def reject(self,name,data=None,manifest=None,category="recipe"):
        data=self.elf if data is None else data
        m=self.manifest if manifest is None else manifest
        v=checker.verify_image(data,m)
        result=dict(name=name,category=category,elf_sha256=sha(data),accepted=v.get("accepted"),reasons=v.get("reasons",[]))
        type(self).mutations.append(result)
        self.assertIs(result["accepted"],False,result);self.assertTrue(result["reasons"],result)

    def accepted(self,art,expected):
        v=admission.verify_for_interface(art.elf,art.manifest,expected)
        self.assertIs(v.get("accepted"),True,v)
        self.assertEqual(len(art.elf),32768)
        self.assertEqual(art.manifest["labels"],{k:pc(i) for k,i in LABELS.items()})
        self.assertEqual(art.manifest["record"],RECORD)
        self.assertEqual(art.manifest["controls"],CONTROLS)
        self.assertEqual(art.manifest["layout"],dict(TEXT=TEXT,RO=RO,DATA=DATA,TABLES=TABLES,VECTOR=VECTOR,
            exception_low=0x40300000,exception_top=EX_TOP,exception_floor=EX_FLOOR,
            task_low=0x40304000,task_top=TASK_TOP,task_floor=TASK_FLOOR,
            initial_task_sp=TASK_FLOOR+expected.stack_extent,text_size=8192,elf_size=32768))
        self.assertEqual(len(art.manifest["fixups"]),41)
        self.assertEqual(len({f["site_va"] for f in art.manifest["fixups"]}),41)
        self.assertEqual(art.manifest["fixups"],sorted(art.manifest["fixups"],key=lambda f:f["site_va"]))
        self.assertEqual((art.stats["source_stream_iterations"],art.stats["source_body_entries"],
                          art.stats["source_operations_emitted"]),(1,1,3))
        self.assertEqual((art.stats["fixup_count"],art.stats["patch_writes"]),(41,41))
        self.assertTrue(all(v==1 for v in art.stats["source_line_visits"].values()))
        return v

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

    def test_exact_loaded_tables_records_and_reports(self):
        self.accepted(self.artifact,self.expected)
        l1=[0]*512;l2=[0]*512;l3=[0]*512
        l1[1]=0x40205003;l2[1]=0x40206003
        for i in (0,1):l3[i]=(TEXT+i*4096)|RX
        for i in (2,4,5,6):l3[i]=(TEXT+i*4096)|RO_XN
        for i in (3,*range(256,264)):l3[i]=(TEXT+i*4096)|RW_XN
        self.assertEqual(self.elf[20480:],struct.pack("<1536Q",*(l1+l2+l3)))
        data=bytearray(4096)
        struct.pack_into("<Q",data,296,7);struct.pack_into("<Q",data,320,7)
        self.assertEqual(self.elf[16384:20480],bytes(data))
        ro=bytearray(4096)
        for i,name in enumerate(("RETURN","REJECT","UNEXPECTED")):
            message=("VEYRA-R7 "+name+"\n").encode()
            ro[32*i:32*i+len(message)]=message
            struct.pack_into("<QQ",ro,128+16*i,0x20026,i)
        self.assertEqual(self.elf[12288:16384],bytes(ro))
        for slot in range(16):
            index=1024+32*slot
            self.assertEqual(word(self.elf,index),branch(index,512 if slot==0 else 915))
            self.assertTrue(all(word(self.elf,i)==0xd503201f for i in range(index+1,index+32)))
        self.assertTrue(all(word(self.elf,i)==0xd503201f for i in range(1536,2048)))

    def test_one_forward_source_and_no_subprocess(self):
        original=io.StringIO
        seen=dict(iterations=0,lines=0)
        class ForwardOnly:
            def __init__(self,text):self.stream=original(text)
            def __iter__(self):
                seen["iterations"]+=1
                if seen["iterations"]!=1:raise AssertionError("source replay")
                for line in self.stream:
                    seen["lines"]+=1;yield line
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
                     source(generation=0),source(generation=65535),source(stack_extent=48),
                     source(stack_extent=65),source(stack_extent=15888),source(probe="irq"),
                     self.text.replace("frame\nsuspend","suspend\nframe"),self.text+"return\n",
                     self.text.replace("\n","\r"),self.text.replace("\n","\u2028"),
                     "\n"*16384+self.text,"#"+"x"*16384+"\n"+self.text,
                     ("#"+"x"*16000+"\n")*66+self.text):
            with self.subTest(text=text[:70]):
                with self.assertRaises((ValueError,TypeError)):
                    emitter.compile_source(text)
        for text in (self.text.replace("\n","\r\n"),"# comment\n\n"+self.text,
                     self.text.replace("seed "+str(DEFAULTS["seed"]),"seed 0x123456789abcdef0")):
            self.assertEqual(emitter.compile_source(text).elf,self.elf)

    def test_container_and_mapping_mutations(self):
        for name,offset,value in (("entry",24,TEXT+4),("phoff",32,72),("section_header",40,4096),
             ("code_physical",88,TEXT+4096),("code_file_size",96,8196),("code_memory_size",104,12288),
             ("code_alignment",112,8),("record_physical_alias",200,TEXT),("tables_memory_tail",272,16384)):
            self.reject(name,put_u64(self.elf,offset,value),category="container")
        self.reject("trailing_bytes",self.elf+b"\0",category="container")
        self.reject("truncated_file",self.elf[:-1],category="container")
        self.reject("header_padding",patch(self.elf,300,"<B",1),category="container")
        for page,index in ((0,0),(0,1),(0,2),(1,0),(1,1),(1,2)):
            at=20480+4096*page+8*index
            old=struct.unpack_from("<Q",self.elf,at)[0]
            self.reject(f"table_parent_{page}_{index}",put_u64(self.elf,at,0 if old else TABLES|3),category="mapping")
        for index in (0,1,2,3,4,5,6,256,257,258,259,260,261,262,263):
            at=28672+8*index;old=struct.unpack_from("<Q",self.elf,at)[0]
            for bit in (1,2,6,7,8,10,11,53,54):
                self.reject(f"leaf_{index}_bit_{bit}",put_u64(self.elf,at,old^(1<<bit)),category="mapping")
        for index in (7,255,264,511):
            self.reject(f"extra_alias_{index}",put_u64(self.elf,28672+8*index,TEXT|RW_XN),category="mapping")

    def test_control_and_entry_state_mutations(self):
        for i in (0,4,12,13,14,15,26,31,36,37,38,39,40,41,42,43,48,49,57,60,62,68,128,285):
            self.reject(f"missing_control_{i}",put_word(self.elf,i,0xd503201f),category="context")
        for i in (19,20,22,27,32,44,55,58,61,63,64,66):
            self.reject(f"wrong_context_literal_{i}",put_word(self.elf,i,word(self.elf,i)^(1<<5)),category="context")
        self.reject("launch_RET_not_ERET",put_word(self.elf,68,0xd65f03c0),category="context")
        self.reject("SVC_wrong_immediate",put_word(self.elf,447,0xd4000f01),category="context")
        self.reject("EL1t_to_SP_EL0_forbidden",put_word(self.elf,449,0xd5184109),category="context")

    def test_save_copy_consume_restore_mutations(self):
        for i in range(513,528):
            self.reject(f"raw_wrong_register_{i}",field(self.elf,i,"rd",31),category="save")
            self.reject(f"raw_overlap_{i}",put_word(self.elf,i,word(self.elf,i)^(1<<15)),category="save")
        self.reject("raw_missing_lr",field(self.elf,528,"rd",31),category="save")
        for i in (529,531,533,535,537,539):
            self.reject(f"raw_wrong_system_destination_{i}",field(self.elf,i,"rd",10),category="save")
        for i in range(562,597,2):
            self.reject(f"copy_wrong_source_{i}",field(self.elf,i-1,"rn",0),category="copy")
        self.reject("copy_uninitialized_padding",put_word(self.elf,597,
                    (word(self.elf,597)&~(0xfff<<10))|(37<<10)),category="copy")
        self.reject("publish_wrong_phase",immediate(self.elf,599,2),category="linearity")
        for i in (694,696,698):
            self.reject(f"missing_consume_store_{i}",put_word(self.elf,i,0xd503201f),category="linearity")
        self.reject("consume_saved_phase",immediate(self.elf,695,1),category="linearity")
        self.reject("consume_twice_count",immediate(self.elf,697,2),category="linearity")
        for i in range(699,709,2):
            self.reject(f"restore_system_wrong_field_{i}",put_word(self.elf,i,word(self.elf,i)^(1<<10)),category="restore")
        for i in range(710,725):
            self.reject(f"restore_gpr_wrong_field_{i}",put_word(self.elf,i,word(self.elf,i)^(1<<15)),category="restore")
        self.reject("restore_base_overwritten",field(self.elf,710,"rd",30),category="restore")
        self.reject("restore_wrong_lr",field(self.elf,725,"rd",29),category="restore")
        self.reject("raw_stack_not_released",put_word(self.elf,726,0xd503201f),category="restore")
        self.reject("resume_RET_not_ERET",put_word(self.elf,727,0xd65f03c0),category="restore")
        self.reject("reject_raw_stack_not_released",put_word(self.elf,905,0xd503201f),category="restore")
        for f in self.manifest["fixups"]:
            i=(f["site_va"]-TEXT)//4
            if f["kind"] == "branch19":
                m=copy.deepcopy(self.manifest)
                m["fixups"]=[r for r in m["fixups"] if r["site_va"] != pc(i)]
                self.reject(f"removed_guard_and_metadata_{i}",put_word(self.elf,i,0xd503201f),m,"linearity")

    def test_records_vectors_and_report_mutations(self):
        for off in (0,224,248,256,264,272,280,288,296,304,312,320,328,4088):
            at=16384+off;old=struct.unpack_from("<Q",self.elf,at)[0]
            self.reject(f"initial_record_{off}",put_u64(self.elf,at,old^1),category="initialization")
        for slot in range(16):
            i=1024+32*slot
            self.reject(f"vector_wrong_kind_{slot}",put_word(self.elf,i,branch(i,915 if slot==0 else 512)),category="vector")
        for i in (448,449,450,451,452,453,454,455,456):
            self.reject(f"return_context_missing_{i}",put_word(self.elf,i,0 if i==448 else 0xd503201f),category="restore")
        self.reject("semihost_other_operation",immediate(self.elf,896,5),category="report")
        self.reject("report_uninitialized_message",patch(self.elf,12288,"<B",0),category="report")

    def test_decoded_record_flow_rejects_without_template_matching(self):
        # Audit-only invocation: boundaries are frozen from an accepted reference,
        # while candidate bytes supply every operand/effect. Candidate metadata
        # cannot move those boundaries or claim a saved/consumed record.
        verdict=checker.verify_image(self.elf,self.manifest)
        self.assertIs(verdict.get("accepted"),True)
        labels=copy.deepcopy(verdict["labels"])
        decoded=checker.decode_bytes(self.elf[4096:12288],TEXT)
        checker._record_flow(decoded,labels,self.manifest)
        first_copy=next(i for i,ins in enumerate(decoded)
                        if 541 <= i < 599 and ins.op=="stp" and ins.rn==0)
        wrong_pair=put_word(self.elf,513,(word(self.elf,513)&~(31|(31<<10)))|1)
        wrong_copy=put_word(self.elf,first_copy,(word(self.elf,first_copy)&~(127<<15))|(2<<15))
        early_consume=put_word(put_word(self.elf,first_copy-1,0xd2800001),first_copy,0xf900a001)
        mutants=(
            ("flow_swapped_raw_gprs",wrong_pair),
            ("flow_wrong_copy_destination",wrong_copy),
            ("flow_consume_before_complete_record",early_consume),
            ("flow_missing_token_consume",put_word(self.elf,694,0xd503201f)),
            ("flow_wrong_restore_base",put_word(self.elf,709,0xaa0103fe)),
            ("flow_lr_from_sp_field",put_word(self.elf,725,(word(self.elf,725)&~(4095<<10))|(31<<10))),
        )
        outcomes=[]
        for name,data in mutants:
            with self.subTest(name=name):
                candidate=checker.decode_bytes(data[4096:12288],TEXT)
                with self.assertRaises(checker.Rejected) as rejected:
                    checker._record_flow(candidate,labels,self.manifest)
                outcomes.append(dict(name=name,reason=str(rejected.exception),elf_sha256=sha(data)))
                self.reject(name,data,category="decoded_record_flow")
        type(self).positive_controls.append(dict(name="independent_decoded_record_flow_mutations",
                                                rejections=len(outcomes),cases=outcomes))

    def test_manifest_exact_types_and_external_pin(self):
        cls=type(self)
        for path,value in authority(self.manifest):
            if type(value) is int:
                bad=replace(self.manifest,path,float(value))
                self.assertIs(checker.verify_image(self.elf,bad).get("accepted"),False,path)
                cls.authority_counts["float_rejections"]+=1
                if value in (0,1):
                    self.assertIs(checker.verify_image(self.elf,replace(self.manifest,path,bool(value))).get("accepted"),False,path)
                    cls.authority_counts["bool_rejections"]+=1
            else:
                self.assertIs(checker.verify_image(self.elf,replace(self.manifest,path,int(value))).get("accepted"),False,path)
                cls.authority_counts["signed_integer_rejections"]+=1
        for key in self.manifest:
            if key not in ("stats","operations"):
                m=copy.deepcopy(self.manifest);del m[key]
                self.assertIs(checker.verify_image(self.elf,m).get("accepted"),False,key)
        m=copy.deepcopy(self.manifest);m["trusted_context"]={"accepted":True}
        self.assertIs(checker.verify_image(self.elf,m).get("accepted"),False)
        m=copy.deepcopy(self.manifest);m["stats"]={"passed":True};m["operations"]="untrusted text"
        self.assertIs(admission.verify_for_interface(self.elf,m,self.expected).get("accepted"),True)
        self.assertIs(checker.verify_image(put_word(self.elf,694,0xd503201f),m).get("accepted"),False)
        for values in (dict(seed=1),dict(nzcv=0),dict(generation=8),dict(stack_extent=64),dict(probe="stale")):
            changed=dict(DEFAULTS);changed.update(values)
            e=admission.ExpectedContext(**changed)
            self.assertIs(admission.verify_for_interface(self.elf,self.manifest,e).get("accepted"),False)
        for key in ("seed","nzcv","generation","stack_extent"):
            e=copy.deepcopy(self.expected);object.__setattr__(e,key,float(getattr(e,key)))
            with self.assertRaises((TypeError,ValueError)):
                admission.verify_for_interface(self.elf,self.manifest,e)

    def test_capstone_all_words_and_new_encodings(self):
        try:import capstone
        except ImportError:self.skipTest("Capstone unavailable; independent decode omitted")
        decoder=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
        ins=list(decoder.disasm(self.elf[4096:12288],TEXT))
        self.assertEqual(len(ins),2048)
        self.assertEqual([i.address for i in ins],[pc(i) for i in range(2048)])
        fixtures={57:("msr","sp_el0, x9"),60:("msr","elr_el1, x9"),62:("msr","spsr_el1, x9"),
          68:("eret",""),128:("msr","spsel, #1"),275:("msr","tpidr_el0, x9"),
          280:("msr","tpidrro_el0, x9"),285:("msr","nzcv, x9"),447:("svc","#0x77"),
          449:("mrs","x9, tpidr_el0"),450:("mrs","x10, tpidrro_el0"),
          529:("mrs","x9, sp_el0"),531:("mrs","x9, elr_el1"),533:("mrs","x9, spsr_el1"),
          535:("mrs","x9, esr_el1"),537:("mrs","x9, tpidr_el0"),539:("mrs","x9, tpidrro_el0"),
          633:("msr","nzcv, xzr"),634:("msr","sp_el0, xzr"),635:("msr","elr_el1, xzr"),
          636:("msr","spsr_el1, xzr"),637:("msr","tpidr_el0, xzr"),638:("msr","tpidrro_el0, xzr"),
          700:("msr","sp_el0, x1"),702:("msr","elr_el1, x1"),704:("msr","spsr_el1, x1"),
          706:("msr","tpidr_el0, x1"),708:("msr","tpidrro_el0, x1"),727:("eret","")}
        for i,wanted in fixtures.items():
            self.assertEqual((ins[i].mnemonic,ins[i].op_str),wanted,i)
        type(self).positive_controls.append(dict(name="capstone_systems_and_vectors",version=capstone.__version__,instructions=2048))

    def test_source_oracle_is_separate_and_record_semantics(self):
        with mock.patch.object(emitter,"compile_source",side_effect=AssertionError("oracle called emitter")), \
             mock.patch.object(checker,"verify_image",side_effect=AssertionError("oracle called checker")):
            for probe in PROBES:
                ref=oracle.evaluate(source(probe=probe))
                resumes=int(probe in ("none","duplicate"))
                self.assertEqual((ref["status"],ref["exit_code"],ref["resumes"]),
                                 ("return" if probe=="none" else "rejected",int(probe!="none"),resumes))
                data=bytes.fromhex(ref["record_data"])
                self.assertEqual(len(data),512)
                self.assertEqual(struct.unpack_from("<Q",data,304)[0],2 if resumes else 1)
                self.assertEqual(struct.unpack_from("<Q",data,312)[0],resumes)
                self.assertEqual(ref["task_canary"],[DEFAULTS["seed"]^0xa5a5a5a5a5a5a5a5]*6)

    def test_admission_precedes_outputs_and_subprocesses(self):
        bad=put_word(self.elf,694,0xd503201f)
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
        for key in ("status","exit_code","resumes","phase","token_generation","record_data","task_canary","initial_sp"):
            self.assertEqual(result[key],reference[key],(name,key))
        trace=result["trace"]
        self.assertTrue(all(trace.get(k) is True for k in ("path_verified","context_verified","memory_verified")))
        self.assertEqual(trace["controls"],{k:CONTROLS[k] for k in ("sctlr","mair","tcr","ttbr0","ttbr1")})
        self.assertEqual(len(trace["svc"]),2 if expected.probe=="duplicate" else 1)
        self.assertEqual(len(trace["eret"]),1+reference["resumes"])
        self.assertEqual(len(trace["resumed"]),reference["resumes"])
        self.assertEqual(trace["phase_stores"],[1,2] if reference["resumes"] else [1])
        self.assertTrue(trace["memory_events"])
        self.assertTrue(all(e["completed"] is True for e in trace["memory_events"]))
        self.assertEqual(len(trace["raw_records"]),len(trace["svc"]))
        for resume in trace["resumed"]:
            interrupted=trace["svc"][0]
            self.assertEqual((resume["regs"],resume["sp"],resume["pstate"],resume["mode"]),
                             (interrupted["regs"],interrupted["sp"],interrupted["pstate"],"EL1t"))
        if expected.probe=="duplicate":
            self.assertEqual(trace["raw_records"][1]["task_record"],result["record_data"])
        type(self).native_cases.append(dict(name=name,source_sha256=sha(text.encode()),reference=reference,execution=result))
        return art,expected,result

    def test_qemu_all_nzcv_and_register_patterns(self):
        if not RUN_QEMU:self.skipTest("actual QEMU explicitly omitted")
        seeds=(0,U64,0x8000000000000000,0x0123456789abcdef)
        for nzcv in range(16):
            self.native_case(f"flags_{nzcv}",nzcv=nzcv,seed=seeds[nzcv%4],
                             generation=(1,7,65534)[nzcv%3],stack_extent=(64,128,15872)[nzcv%3])
        for i,seed in enumerate((1,1<<63,0xa5a5a5a5a5a5a5a5,0xdeadbeefcafebabe)):
            self.native_case(f"seed_{i}",seed=seed,stack_extent=64 if i%2 else 15872)

    def test_qemu_stale_duplicate_and_invalid_saved_context(self):
        if not RUN_QEMU:self.skipTest("actual QEMU explicitly omitted")
        for probe in PROBES[1:]:
            for g,flags,extent,seed in ((1,0,64,0),(7,10,128,DEFAULTS["seed"]),(65534,15,15872,U64)):
                self.native_case(f"{probe}_{g}",probe=probe,generation=g,nzcv=flags,stack_extent=extent,seed=seed)

    def test_qemu_observer_rejects_forged_register_and_path_records(self):
        if not RUN_QEMU:self.skipTest("actual QEMU explicitly omitted")
        art,expected,result=self.native_case("observer_reference")
        records=_parse_trace(Path(result["trace"]["path"]).read_text())
        verdict=admission.verify_for_interface(art.elf,art.manifest,expected)
        for target,key in ((pc(448),"X00"),(pc(448),"X28"),(pc(448),"PSTATE"),
                           (pc(541),"SP"),(pc(600),"X01"),(pc(699),"PC")):
            mutant=copy.deepcopy(records)
            at=next(r for r in mutant if r["PC"]==target)
            at[key]^=16 if key in ("SP","PC") else 1
            with self.subTest(target=target,key=key):
                with self.assertRaises(ValueError):
                    run_qemu._inspect_trace(mutant,expected,verdict,art.elf)
        with self.assertRaises(ValueError):
            run_qemu._inspect_trace(records[:-1],expected,verdict,art.elf)
        type(self).positive_controls.append(dict(name="observer_rejects_forged_context_and_truncation",rejections=7))

    def test_z_inputs_unchanged(self):
        self.assertEqual(input_hashes(),type(self).hashes)


def main(argv=None):
    global QEMU,QEMU_OUTPUT,RUN_QEMU
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu",type=Path)
    parser.add_argument("--without-qemu",action="store_true")
    parser.add_argument("--json",type=Path,default=ROOT/"results"/"summary.json")
    parser.add_argument("--log",type=Path,default=ROOT/"results"/"tests.log")
    args=parser.parse_args(argv)
    if args.qemu is None and not args.without_qemu:
        parser.error("--qemu required; --without-qemu explicitly records omitted execution")
    QEMU,RUN_QEMU=args.qemu,not args.without_qemu
    QEMU_OUTPUT=args.json.parent/(args.json.stem+"_qemu")
    if RUN_QEMU and QEMU_OUTPUT.exists() and any(QEMU_OUTPUT.iterdir()):
        parser.error("execution output directory must be new or empty")
    args.log.parent.mkdir(parents=True,exist_ok=True)
    with args.log.open("w") as log:
        result=unittest.TextTestRunner(stream=log,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ContextTests))
    cls=ContextTests
    failures=[dict(test=str(t),traceback=s) for t,s in result.failures+result.errors]
    skipped=[dict(test=str(t),reason=s) for t,s in result.skipped]
    outcomes={}
    for case in getattr(cls,"native_cases",[]):
        key=case["execution"]["expected_interface"]["probe"]
        outcomes[key]=outcomes.get(key,0)+1
    full=result.wasSuccessful() and RUN_QEMU and not skipped
    report=dict(status="passed" if result.wasSuccessful() else "failed",full_gate=full,qemu_requested=RUN_QEMU,
        unit_tests=result.testsRun,failures=failures,skipped=skipped,implementation_sha256=input_hashes(),
        source_shapes=len(getattr(cls,"shapes",[])),compiled_shapes=getattr(cls,"shapes",[]),
        mutation_count=len(getattr(cls,"mutations",[])),mutations=getattr(cls,"mutations",[]),
        authority_type_regressions=getattr(cls,"authority_counts",{}),positive_controls=getattr(cls,"positive_controls",[]),
        qemu_execution_cases=len(getattr(cls,"native_cases",[])),qemu_cases=getattr(cls,"native_cases",[]),outcomes=outcomes,
        scope="closed masked single-CPU EL1t synchronous SVC/EL1h context save and ERET resume",
        limitations=["Reconstructed memory is derived from completed decoded instructions and actual registers, not a separate hardware readback.",
          "No EL0, IRQ preemption, scheduler, migration, SMP, dynamic mapping, DMA or physical cache/timing claim.",
          "The single record and token are serialized by the noninterruptible one-CPU adapter; no concurrent atomicity theorem.",
          "The named cold loader, ISA model, decoders/checkers, trace observer and semihost primitives remain trusted.",
          "Finite execution and mutation evidence is not a general soundness or source-preservation theorem."])
    args.json.parent.mkdir(parents=True,exist_ok=True)
    args.json.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({k:report[k] for k in ("status","full_gate","unit_tests","source_shapes","mutation_count","qemu_execution_cases","outcomes")},indent=2))
    if failures:print("Failure details: "+str(args.log))
    return 0 if result.wasSuccessful() and (full or not RUN_QEMU) else 1


if __name__ == "__main__":
    raise SystemExit(main())
