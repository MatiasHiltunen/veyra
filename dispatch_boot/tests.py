"""Independent R10 dispatch, exact-image and real-QEMU regression gate.

Assertions follow CONTRACT.md and decoded artifacts. The test author did not
read the R10 emitter or checker implementation. Flow-only attacks bypass recipe
matching, and trace attacks modify records from actual successful QEMU runs.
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
from dispatch_boot import admission,checker,emitter,model,oracle,run_qemu
from boot.run_qemu import _parse_trace

U64 = (1<<64)-1
TEXT,RO,DATA,TABLES,USER,VECTOR = 0x40200000,0x40208000,0x40209000,0x4020a000,0x4020d000,0x40207000
EX_TOP,RAW = 0x40304000,0x40303e00
KERNEL_FLOOR = (0x40304200,0x40308200)
USER_TOP = (0x4030d000,0x4030e000)
RX,RO_XN,RW_XN,USER_RX,USER_RW = 0x0040000000000783,0x0060000000000783,0x0060000000000703,0x00200000000007c3,0x0060000000000743
PROBES = ("none","a_stale_run","b_stale_run","a_kernel_stale","b_kernel_stale","a_user_stale","b_user_stale")
DEFAULTS = dict(seed=0x123456789abcdef0,nzcv=10,generation=7,stack_extent=15872,probe="none")
TEXT_LABELS = dict(entry=0,enable_write=48,after_enable=50,mmu_live=55,irq_setup=64,el0_entry=256,
    a_el0_route=304,b_el0_route=320,irq_entry=384,a_launch=512,b_launch=768,a_user_capture=1024,b_user_capture=1280,
    a_kernel_entry=1536,a_kernel_timer=1704,a_kernel_unmask=1727,a_kernel_resume_first=1728,a_kernel_resume_body=1729,
    a_kernel_ret=1736,a_kernel_done=1792,b_kernel_entry=1920,b_kernel_timer=2088,b_kernel_unmask=2111,
    b_kernel_resume_first=2112,b_kernel_resume_body=2113,b_kernel_ret=2120,b_kernel_done=2176,
    a_kernel_capture=2304,b_kernel_capture=2816,a_kernel_resume=3328,b_kernel_resume=3712,
    a_user_return=4096,b_user_return=4480,a_finish=4864,b_finish=5120,report_return=5632,report_reject=5648,
    report_fault=5664,unexpected=5680,park=5712,code_end=5714,vector_base=7168)
USER_LABELS = dict(user_entry=0,user_svc=192,user_resume_first=193,user_resume_body=194,user_ret=201,user_done=224,user_stop=225)
TRANSFERS = ("a_fresh","a_suspend","b_fresh","b_suspend","a_resume","a_finish","b_resume","b_finish")
ORACLE_KEYS = ("status","exit_code","kernel_entries","kernel_resumes","user_resumes","dispatches",
    "current_task","transfer","step","task_a","task_b","irq_entries","irq_acknowledgements",
    "irq_deactivations","irq_id","timer_control")
QEMU = None
RUN_QEMU = True
QEMU_OUTPUT = ROOT/"results"/"qemu"


def source(**kwargs):
    values = dict(DEFAULTS); values.update(kwargs)
    header = ("veyra-dispatch-boot 1\nplatform a53-qemu-9.2-dispatch\n"
        f"seed {values['seed']}\nnzcv {values['nzcv']}\ngeneration {values['generation']}\n"
        f"stack_extent {values['stack_extent']}\nprobe {values['probe']}\n")
    return header+"".join(f"fn {task}_{mode}\nframe\n{operation}\nreturn\nend\n"
        for task in ("a","b") for mode,operation in (("user","syscall"),("kernel","timer_irq")))


def fixture(**kwargs):
    values = dict(DEFAULTS); values.update(kwargs)
    text = source(**values)
    return text,emitter.compile_source(text),admission.ExpectedDispatch(**values)


def sha(data): return hashlib.sha256(data).hexdigest()
def pc(index): return TEXT+4*index


def offset(address):
    if TEXT <= address < TEXT+32768: return 4096+address-TEXT
    if USER <= address < USER+8192: return 57344+address-USER
    raise ValueError("not code")


def word(data,address): return struct.unpack_from("<I",data,offset(address))[0]
def patch(data,off,fmt,value):
    result = bytearray(data); struct.pack_into(fmt,result,off,value); return bytes(result)
def put_word(data,address,value): return patch(data,offset(address),"<I",value)
def put_u64(data,off,value): return patch(data,off,"<Q",value)
def field(data,address,name,value):
    shift = {"rd":0,"rn":5,"rt2":10,"rm":16}[name]
    return put_word(data,address,(word(data,address)&~(31<<shift))|(value<<shift))
def branch(address,target): return 0x14000000|(((target-address)//4)&0x3ffffff)
def code(data): return checker.decode_bytes(data[4096:36864],TEXT)+checker.decode_bytes(data[57344:65536],USER)


def authority(value,path=()):
    if type(value) in (int,bool): yield path,value
    elif type(value) is dict:
        for key,child in value.items():
            if key not in ("operations","stats"): yield from authority(child,path+(key,))
    elif type(value) is list:
        for index,child in enumerate(value): yield from authority(child,path+(index,))


def replace(value,path,new):
    result = copy.deepcopy(value); at = result
    for key in path[:-1]: at = at[key]
    at[path[-1]] = new
    return result


def input_hashes():
    names = ["dispatch_boot/"+name for name in ("CONTRACT.md","emitter.py","checker.py","admission.py",
        "oracle.py","model.py","run_qemu.py","tests.py")]
    names += ["context_boot/run_qemu.py","context_boot/checker.py","boot/run_qemu.py","mmu_boot/run_qemu.py",
              "spike/checker.py","irq_boot/CONTRACT.md","irq_boot/checker.py"]
    return {name:sha((REPO/name).read_bytes()) for name in names}


class DispatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text,cls.artifact,cls.expected = fixture()
        cls.elf,cls.manifest = cls.artifact.elf,cls.artifact.manifest
        cls.hashes = input_hashes()
        cls.shapes=[]; cls.mutations=[]; cls.native_cases=[]; cls.flow_mutations=[]; cls.positive_controls=[]
        cls.authority_counts=dict(float_rejections=0,bool_rejections=0,signed_integer_rejections=0)

    def reject(self,name,data=None,manifest=None,category="native"):
        data = self.elf if data is None else data
        result = checker.verify_image(data,self.manifest if manifest is None else manifest)
        evidence = dict(name=name,category=category,elf_sha256=sha(data),accepted=result.get("accepted"),reasons=result.get("reasons",[]))
        type(self).mutations.append(evidence)
        self.assertIs(evidence["accepted"],False,evidence)
        self.assertTrue(evidence["reasons"],evidence)

    def accepted(self,art,expected):
        verdict = admission.verify_for_interface(art.elf,art.manifest,expected)
        self.assertIs(verdict.get("accepted"),True,verdict)
        self.assertEqual(len(art.elf),73728)
        for name,index in TEXT_LABELS.items(): self.assertEqual(art.manifest["labels"][name],pc(index),name)
        for task,prefix in enumerate(("a","b")):
            for name,index in USER_LABELS.items():
                self.assertEqual(art.manifest["labels"][prefix+"_"+name],USER+4096*task+4*index,name)
        self.assertEqual(art.manifest["dispatch"],dict(current=2048,transfer=2056,step=2064,a_slot=2112,b_slot=2144,
                                                     phase=0,epoch=8,token=16,count=24))
        fixes = art.manifest["fixups"]
        self.assertEqual(fixes,sorted(fixes,key=lambda item:item["site_va"]))
        self.assertEqual(len({f["site_va"] for f in fixes}),len(fixes))
        self.assertEqual({i.pc for i in code(art.elf) if i.op in ("b","b_cond")},{f["site_va"] for f in fixes})
        self.assertEqual((art.stats["source_stream_iterations"],art.stats["source_body_entries"],art.stats["source_operations_emitted"]),(1,4,12))
        self.assertEqual((art.stats["fixup_count"],art.stats["patch_writes"]),(len(fixes),len(fixes)))
        self.assertTrue(all(v == 1 for v in art.stats["source_line_visits"].values()))
        return verdict

    def test_all_nzcv_and_seven_probe_shapes(self):
        for flags in range(16):
            for probe in PROBES:
                text,art,expected = fixture(nzcv=flags,seed=(0,U64,1<<63,DEFAULTS["seed"])[flags%4],probe=probe,
                    generation=(1,7,65533)[flags%3],stack_extent=(64,128,15872)[flags%3])
                with self.subTest(nzcv=flags,probe=probe):
                    self.accepted(art,expected)
                    type(self).shapes.append(dict(source_sha256=sha(text.encode()),elf_sha256=sha(art.elf),
                        nzcv=flags,probe=probe,generation=expected.generation,stack_extent=expected.stack_extent))

    def test_exact_tables_four_records_dispatch_and_vectors(self):
        self.accepted(self.artifact,self.expected)
        l1=[0]*512; l2=[0]*512; l3=[0]*512
        l1[0]=0x4020f003; l1[1]=0x4020b003; l2[1]=0x4020c003
        for i in range(17):
            flags = RX if i < 8 else USER_RX if i in (13,14) else RW_XN if i == 9 else RO_XN
            l3[i] = (TEXT+4096*i)|flags
        for i in range(256,270): l3[i]=(TEXT+4096*i)|(USER_RW if i >= 268 else RW_XN)
        self.assertEqual(self.elf[45056:57344],struct.pack("<1536Q",*(l1+l2+l3)))
        d2=[0]*512;d3=[0]*512;d2[64]=0x40210003
        d3[0]=0x0060000008000707;d3[16]=0x0060000008010707
        self.assertEqual(self.elf[65536:],struct.pack("<1024Q",*(d2+d3)))
        data=bytearray(4096)
        for task in range(2):
            for base in (task*1024,task*1024+512):
                for off in (296,320): struct.pack_into("<Q",data,base+off,7+task)
            struct.pack_into("<QQQQ",data,2112+32*task,0,7+task,7+task,0)
        self.assertEqual(self.elf[40960:45056],bytes(data))
        for slot in range(16):
            address=VECTOR+128*slot;target=pc(384 if slot==1 else 256 if slot==8 else 5680)
            self.assertEqual(word(self.elf,address),branch(address,target))
            self.assertTrue(all(word(self.elf,address+4*i)==0xd503201f for i in range(1,32)))
        for task in range(2):
            self.assertTrue(all(word(self.elf,USER+4096*task+4*i)==0xd503201f for i in range(226,1024)))

    def test_one_forward_scan_four_bodies_and_source_limits(self):
        original=io.StringIO;seen=dict(iterations=0,lines=0)
        class ForwardOnly:
            def __init__(self,text): self.stream=original(text)
            def __iter__(self):
                seen["iterations"]+=1
                if seen["iterations"] != 1: raise AssertionError("source replay")
                for line in self.stream: seen["lines"]+=1; yield line
            def seek(self,*args): raise AssertionError("source seek")
            def read(self,*args): raise AssertionError("bulk source read")
            def readline(self,*args): raise AssertionError("source replay")
        with mock.patch.object(io,"StringIO",ForwardOnly), \
             mock.patch.object(subprocess,"run",side_effect=AssertionError("production subprocess")), \
             mock.patch.object(subprocess,"Popen",side_effect=AssertionError("production subprocess")):
            art=emitter.compile_source(self.text)
        self.assertEqual(art.elf,self.elf)
        self.assertEqual(seen,dict(iterations=1,lines=27))
        for text in (source(seed=-1),source(seed=U64+1),source(nzcv=16),source(generation=0),source(generation=65534),
            source(stack_extent=48),source(stack_extent=65),source(stack_extent=15888),source(probe="kernel_stale"),
            self.text.replace("fn b_user","fn a_user"),self.text.replace("frame\ntimer_irq","timer_irq\nframe"),
            self.text+"return\n",self.text.replace("\n","\r"),self.text.replace("\n","\u2028"),
            "\n"*16384+self.text,"#"+"x"*16384+"\n"+self.text,("#"+"x"*16000+"\n")*66+self.text):
            with self.subTest(text=text[:60]):
                with self.assertRaises((ValueError,TypeError)): emitter.compile_source(text)

    def test_new_container_mapping_and_initial_authority_mutations(self):
        for name,off,value in (("text_mem_tail",104,36864),("record_alias",200,TEXT),
                ("user_mem_tail",328,12288),("device_tables_alias",368,TEXT)):
            self.reject(name,put_u64(self.elf,off,value),category="container")
        self.reject("elf_trailing",self.elf+b"\0",category="container")
        self.reject("elf_truncated",self.elf[:-1],category="container")
        for index in (7,8,9,10,13,14,15,16,260,264,267,268,269):
            at=53248+8*index;old=struct.unpack_from("<Q",self.elf,at)[0]
            for bit in (1,6,7,53,54):
                self.reject(f"page_{index}_role_{bit}",put_u64(self.elf,at,old^(1<<bit)),category="mapping")
        for at in (2048,2056,2064,2112,2120,2128,2136,2144,2152,2160,2168,2176,4088):
            file_at=40960+at;old=struct.unpack_from("<Q",self.elf,file_at)[0]
            self.reject(f"initial_dispatch_{at}",put_u64(self.elf,file_at,old^1),category="dispatch")
        for base in (0,512,1024,1536):
            for off in (248,256,264,272,296,304,312,320,328,504):
                at=40960+base+off;old=struct.unpack_from("<Q",self.elf,at)[0]
                self.reject(f"record_{base}_{off}",put_u64(self.elf,at,old^1),category="record")

    def test_dispatch_and_cross_task_flow_mutations_without_recipe(self):
        verdict=self.accepted(self.artifact,self.expected);labels=copy.deepcopy(verdict["labels"])
        instructions=code(self.elf)
        checker._dispatch_flow(instructions,labels,self.manifest)
        mutations=[];nop=0xd503201f
        for name in TRANSFERS:
            begin,commit=labels[name+"_dispatch_begin"],labels[name+"_dispatch_commit"]
            mutations += [(name+"_omit_begin",put_word(self.elf,begin,nop)),
                          (name+"_omit_commit",put_word(self.elf,commit,nop)),
                          (name+"_wrong_begin_task",put_word(self.elf,begin-4,word(self.elf,begin-4)^(1<<5)))]
            stores=[i for i in instructions if begin < i.pc < commit and i.op=="str"]
            for ins in stores:
                mutations.append((name+f"_missing_store_{ins.pc:x}",put_word(self.elf,ins.pc,nop)))
        for prefix,kind,start_name in (("a","fresh","a_launch"),("b","fresh","b_launch"),
                                      ("a","resume","a_kernel_resume"),("b","resume","b_kernel_resume")):
            guards=[i for i in instructions if labels[start_name] <= i.pc < labels[prefix+"_"+kind+"_dispatch_begin"]
                    and i.op=="b_cond"]
            self.assertGreaterEqual(len(guards),7)
            for index in (0,5,len(guards)-1):
                mutations.append((prefix+"_"+kind+f"_missing_guard_{index}",put_word(self.elf,guards[index].pc,nop)))
        for prefix in ("a","b"):
            for kind in ("kernel","user"):
                start=labels[prefix+"_"+kind+"_consume"]
                for delta in (0,8,16):
                    mutations.append((prefix+"_"+kind+f"_missing_consume_{delta}",put_word(self.elf,start+delta,nop)))
                restore=labels[prefix+"_"+kind+"_restore"]
                mutations.append((prefix+"_"+kind+"_SP_from_ELR",put_word(self.elf,restore,
                    (word(self.elf,restore)&~(4095<<10))|(32<<10))))
                mutations.append((prefix+"_"+kind+"_wrong_LR",put_word(self.elf,restore+104,
                    (word(self.elf,restore+104)&~(4095<<10))|(31<<10))))
                mutations.append((prefix+"_"+kind+"_wrong_restore_base",put_word(self.elf,restore+40,0xaa0303fe)))
            captures=[i for i in instructions if labels[prefix+"_kernel_capture"] <= i.pc < labels[prefix+"_kernel_publish"]
                      and i.op=="stp" and i.rn==0]
            self.assertTrue(captures)
            mutations.append((prefix+"_kernel_copy_wrong_record",field(self.elf,captures[0].pc,"rn",3)))
        mutations += [
            ("IRQ_missing_disable",put_word(self.elf,labels["irq_disable"],nop)),
            ("IRQ_missing_disable_DSB",put_word(self.elf,labels["irq_disable"]+20,nop)),
            ("IRQ_missing_EOI",put_word(self.elf,labels["irq_eoi"],nop)),
            ("IRQ_missing_EOI_DSB",put_word(self.elf,labels["irq_eoi"]+4,nop)),
            ("IRQ_missing_EOI_ISB",put_word(self.elf,labels["irq_eoi"]+8,nop)),
            ("IRQ_duplicate_EOI",put_word(self.elf,labels["irq_eoi"]+4,word(self.elf,labels["irq_eoi"]))),
            ("B_user_saves_wrong_raw_GPR",field(self.elf,labels["el0_entry"]+4,"rd",1)),
        ]
        for name,data in mutations:
            with self.subTest(name=name):
                with self.assertRaises(checker.Rejected) as rejected:
                    checker._dispatch_flow(code(data),labels,self.manifest)
                type(self).flow_mutations.append(dict(name=name,reason=str(rejected.exception),elf_sha256=sha(data)))
                self.reject(name,data,category="decoded_dispatch_flow")

    def test_dispatch_guards_cannot_be_removed_with_fixup_metadata(self):
        labels=self.manifest["labels"]
        # The adapter flow starts at recipe-established body boundaries. Timer
        # comparator and unmask body instructions belong to full-image checking;
        # actual rearm and delivery are independently checked in the observer.
        for name,label in (("B_timer_without_rearm","b_kernel_timer"),("B_IRQ_stays_masked","b_kernel_unmask")):
            self.reject(name,put_word(self.elf,labels[label],0xd503201f),category="body_boundary_recipe")
        windows=[(labels[name+"_launch"],labels[name+"_fresh_dispatch_begin"]) for name in ("a","b")]
        windows += [(labels[name+"_kernel_resume"],labels[name+"_resume_dispatch_begin"]) for name in ("a","b")]
        for ins in code(self.elf):
            if ins.op=="b_cond" and any(low <= ins.pc < high for low,high in windows):
                metadata=copy.deepcopy(self.manifest)
                metadata["fixups"]=[f for f in metadata["fixups"] if f["site_va"]!=ins.pc]
                data=put_word(self.elf,ins.pc,0xd503201f)
                self.reject(f"guard_and_fixup_removed_{ins.pc:x}",data,metadata,"dispatch_guard")

    def test_manifest_exact_types_and_independent_interface(self):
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
        for values in (dict(seed=1),dict(nzcv=0),dict(generation=8),dict(stack_extent=64),dict(probe="b_stale_run")):
            changed=dict(DEFAULTS);changed.update(values)
            self.assertIs(admission.verify_for_interface(self.elf,self.manifest,admission.ExpectedDispatch(**changed)).get("accepted"),False)
        for key in ("seed","nzcv","generation","stack_extent"):
            expected=copy.deepcopy(self.expected);object.__setattr__(expected,key,float(getattr(expected,key)))
            with self.assertRaises((TypeError,ValueError)): admission.verify_for_interface(self.elf,self.manifest,expected)

    def test_independent_disassembly_and_admission_precedes_execution(self):
        from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
        disassembler=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
        words=code(self.elf)
        for ins in words:
            decoded=list(disassembler.disasm(struct.pack("<I",ins.word),ins.pc))
            self.assertEqual(len(decoded),1,(ins.pc,ins.word))
            self.assertEqual(decoded[0].size,4)
            if ins.op in ("ldr","str") and ins.width==32: self.assertTrue(decoded[0].op_str.startswith("w"))
        type(self).positive_controls.append(dict(name="independent_capstone_all_words",words=len(words)))
        with tempfile.TemporaryDirectory() as temporary, \
             mock.patch.object(run_qemu,"_run",side_effect=AssertionError("unadmitted subprocess")):
            out=Path(temporary)/"never_created"
            with self.assertRaises(ValueError):
                run_qemu.execute(self.elf+b"\0",self.manifest,expected_interface=self.expected,
                                 qemu="missing",output_dir=out)
            self.assertFalse(out.exists())
        with mock.patch.object(emitter,"compile_source",side_effect=AssertionError("oracle used emitter")), \
             mock.patch.object(checker,"verify_image",side_effect=AssertionError("oracle used checker")):
            result=oracle.evaluate(self.text)
        self.assertEqual(result["dispatches"],4)

    def test_finite_model_matches_native_store_protocol(self):
        suite=model.run_suite()
        type(self).model_suite=suite
        self.assertIs(suite.get("passed"),True,suite)
        events=model.successful_events(self.expected.generation)
        result=model.verify_events(events,self.expected.generation)
        self.assertIsInstance(result,dict)
        self.assertIs(result.get("accepted"),True,result)
        stores=[i for i,event in enumerate(events) if event["kind"]=="store"]
        self.assertGreater(len(stores),20)
        for index in (stores[0],stores[1],stores[-1]):
            mutant=copy.deepcopy(events);del mutant[index]
            self.assertIs(model.verify_events(mutant,self.expected.generation).get("accepted"),False)
        type(self).positive_controls.append(dict(name="model_missing_native_store",rejections=3))

    def native_case(self,name,**values):
        text,art,expected=fixture(**values)
        self.accepted(art,expected)
        reference=oracle.evaluate(text)
        result=run_qemu.execute(art.elf,art.manifest,expected_interface=expected,qemu=QEMU,output_dir=QEMU_OUTPUT/name)
        for key in ORACLE_KEYS: self.assertEqual(result[key],reference[key],(name,key))
        trace=result["trace"]
        self.assertTrue(result["passed"])
        self.assertTrue(all(trace[key] for key in ("path_verified","context_verified","memory_verified",
                                                   "permissions_verified","irq_verified","dispatch_verified")))
        self.assertEqual([entry["task"] for entry in trace["irq"]],[0,1])
        self.assertEqual([entry["inherited_esr"] for entry in trace["irq"]],[0x56000088]*2)
        self.assertTrue(all(event["completed"] for event in trace["memory_events"]))
        self.assertTrue(trace["dispatch_events"])
        type(self).native_cases.append(dict(name=name,source_sha256=sha(text.encode()),reference=reference,execution=result))
        return art,expected,result

    def test_qemu_nzcv_two_task_patterns_and_stack_boundaries(self):
        if not RUN_QEMU: self.skipTest("actual QEMU explicitly omitted")
        for flags in range(16):
            self.native_case(f"flags_{flags}",nzcv=flags,seed=(0,U64,1<<63,DEFAULTS["seed"])[flags%4],
                generation=(1,7,65533)[flags%3],stack_extent=(64,128,15872)[flags%3])
        for name,seed in (("A_user_floor_zero",0x1d1d1d1d1d1d1d1d),
                          ("B_user_floor_zero",0x1d1d1d1d1d1d1d1d^0x5555555555555555),
                          ("A_user_floor_other_kernel",KERNEL_FLOOR[1]^0x1d1d1d1d1d1d1d1d),
                          ("B_user_floor_u64",U64^0x1d1d1d1d1d1d1d1d^0x5555555555555555)):
            self.native_case(name,seed=seed,stack_extent=64)

    def test_qemu_all_stale_token_rejections_after_both_irqs(self):
        if not RUN_QEMU: self.skipTest("actual QEMU explicitly omitted")
        for probe in PROBES[1:]:
            for generation,nzcv,extent,seed in ((1,0,64,0),(65533,15,15872,U64)):
                self.native_case(probe+"_"+str(generation),probe=probe,generation=generation,nzcv=nzcv,
                                 stack_extent=extent,seed=seed)

    def test_qemu_observer_rejects_forged_handoff_and_rearm_trace(self):
        if not RUN_QEMU: self.skipTest("actual QEMU explicitly omitted")
        art,expected,result=self.native_case("observer_reference")
        records=_parse_trace(Path(result["trace"]["path"]).read_text())
        verdict=admission.verify_for_interface(art.elf,art.manifest,expected);labels=verdict["labels"]
        attacks=[]
        for name,key in (("b_user_entry","X00"),("a_kernel_resume_first","SP"),("b_kernel_resume_first","X28"),
                         ("a_user_resume_first","X28"),("b_user_resume_first","PSTATE"),
                         ("b_user_resume_first","X00"),("a_kernel_restore","PC"),("b_kernel_restore","PC")):
            mutant=copy.deepcopy(records);record=next(r for r in mutant if r["PC"]==labels[name])
            record[key]^=16 if key in ("SP","PC") else 1
            attacks.append((name+"_"+key,mutant))
        for occurrence in (0,1):
            irq_index=[i for i,r in enumerate(records) if r["PC"]==VECTOR+0x80][occurrence]
            for key,value in (("PC",VECTOR),("SP",EX_TOP-16),("PSTATE",0x345)):
                mutant=copy.deepcopy(records);mutant[irq_index][key]=value
                attacks.append((f"irq{occurrence}_"+key,mutant))
            mutant=copy.deepcopy(records);del mutant[irq_index-1]
            attacks.append((f"irq{occurrence}_missing_unmask",mutant))
            mutant=copy.deepcopy(records)
            item=[r for r in mutant if r["PC"]==labels["irq_ack"]+4][occurrence];item["X09"]=31
            attacks.append((f"irq{occurrence}_wrong_IAR",mutant))
            mutant=copy.deepcopy(records)
            item=[r for r in mutant if r["PC"]==labels["irq_eoi"]][occurrence];item["X10"]=31
            attacks.append((f"irq{occurrence}_wrong_EOI",mutant))
        for name in ("a_suspend","b_suspend","a_resume","b_resume","a_finish","b_finish"):
            mutant=copy.deepcopy(records)
            index=next(i for i,r in enumerate(mutant) if r["PC"]==labels[name+"_dispatch_commit"])
            del mutant[index]
            attacks.append((name+"_missing_commit_record",mutant))
        mutant=copy.deepcopy(records)
        del mutant[next(i for i,r in enumerate(mutant) if r["PC"]==labels["b_kernel_timer"])]
        attacks.append(("second_timer_missing_comparator_record",mutant))
        mutant=copy.deepcopy(records)
        next(r for r in mutant if r["PC"]==labels["b_kernel_timer"]+20)["X09"]=0
        attacks.append(("second_timer_wrong_enabled_readback",mutant))
        mutant=copy.deepcopy(records)
        del mutant[next(i for i,r in enumerate(mutant) if r["PC"]==labels["irq_eoi"]+4)]
        attacks.append(("first_EOI_missing_completion_DSB_record",mutant))
        attacks += [("truncated",records[:-1]),("empty",[])]
        for name,mutant in attacks:
            with self.subTest(name=name):
                with self.assertRaises(ValueError): run_qemu._inspect_trace(mutant,expected,verdict,art.elf)
        type(self).positive_controls.append(dict(name="forged_dispatch_IRQ_and_trace_rejections",rejections=len(attacks),
                                                cases=[name for name,_ in attacks]))

    def test_z_inputs_unchanged(self): self.assertEqual(input_hashes(),type(self).hashes)


def main(argv=None):
    global QEMU,QEMU_OUTPUT,RUN_QEMU
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu",type=Path);parser.add_argument("--without-qemu",action="store_true")
    parser.add_argument("--json",type=Path,default=ROOT/"results"/"summary.json")
    parser.add_argument("--log",type=Path,default=ROOT/"results"/"tests.log")
    args=parser.parse_args(argv)
    if args.qemu is None and not args.without_qemu: parser.error("--qemu required; --without-qemu records omitted execution")
    QEMU,RUN_QEMU=args.qemu,not args.without_qemu
    QEMU_OUTPUT=args.json.parent/(args.json.stem+"_qemu")
    if RUN_QEMU and QEMU_OUTPUT.exists() and any(QEMU_OUTPUT.iterdir()): parser.error("execution output directory must be new or empty")
    args.log.parent.mkdir(parents=True,exist_ok=True)
    with args.log.open("w") as log:
        result=unittest.TextTestRunner(stream=log,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(DispatchTests))
    cls=DispatchTests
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
        flow_mutations=getattr(cls,"flow_mutations",[]),flow_mutation_count=len(getattr(cls,"flow_mutations",[])),
        model_suite=getattr(cls,"model_suite",{}),
        authority_type_regressions=getattr(cls,"authority_counts",{}),positive_controls=getattr(cls,"positive_controls",[]),
        qemu_execution_cases=len(getattr(cls,"native_cases",[])),qemu_cases=getattr(cls,"native_cases",[]),outcomes=outcomes,
        scope="closed two-task single-CPU dispatch with separate user/kernel records and two actual timer IRQs",
        limitations=["Reconstructed memory comes from completed decoded instructions and actual registers, not separate hardware readback.",
            "Shared address space, closed schedule, no arbitrary preemption, migration, SMP, root retirement, DMA or physical timing claim.",
            "Dispatch transfers are serialized masked native stores, not a concurrent-atomicity theorem.",
            "Finite execution, model exploration and mutation evidence is not a general soundness or source-preservation theorem."])
    args.json.parent.mkdir(parents=True,exist_ok=True);args.json.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({key:report[key] for key in ("status","full_gate","unit_tests","source_shapes","mutation_count","flow_mutation_count","qemu_execution_cases","outcomes")},indent=2))
    if failures: print("Failure details: "+str(args.log))
    return 0 if result.wasSuccessful() and (full or not RUN_QEMU) else 1


if __name__ == "__main__": raise SystemExit(main())
