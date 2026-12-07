"""Executable H0/H1 judgement experiment, NOT an A64/native ownership checker.

Facts and concrete values are separate. Version IDs are immutable value facts,
not an optimizing IR or a retained source-body representation. All storage is
finite in each experiment; allocation/provider correctness is a model premise.
"""
from dataclasses import dataclass, field

class Reject(ValueError):
    pass

def require(condition, reason):
    if not condition:
        raise Reject(reason)

@dataclass(frozen=True)
class Scalar:
    version: int

@dataclass(frozen=True)
class Owner:
    region: int

@dataclass(frozen=True)
class Ptr:
    region: int
    offset_version: int
    anchor: int
    epoch: int

@dataclass(frozen=True)
class ViewLength:
    anchor: int
    epoch: int
    length: int

@dataclass
class Region:
    base: int
    size: int
    prefix: int
    owner_location: str
    live: bool = True
    data: dict = field(default_factory=dict)

@dataclass
class View:
    region: int
    lo: int
    hi: int
    mode: str
    epoch: int = 0
    live: bool = True

@dataclass
class Slots:
    base: int
    n: int
    size: int
    entries: list
    tags: list
    payloads: list
    empty_prefix: int
    live: bool = True

@dataclass
class Cursor:
    array: str
    index: int
    prior_prefix: int

class Kernel:
    def __init__(self):
        self.regions = {}
        self.views = {}
        self.versions = {}
        self.version_counter = 0
        self.values = {}             # typed value at a register or stack home
        self.bits = {}               # actual model word, including inactive bits
        self.homes = {}              # separately declared 8-byte stack cells
        self.arrays = {}
        self.cursor = None
        self.next_base = 0x100000
        self.steps = 0

    def _boundary(self):
        self.steps += 1
        self.check_concrete()
        referenced = {v.version for v in self.values.values() if isinstance(v, Scalar)}
        referenced |= {v.offset_version for v in self.values.values() if isinstance(v, Ptr)}
        self.versions = {k:v for k,v in self.versions.items() if k in referenced}

    def declare_home(self, name, offset, frame=256):
        require(name not in self.homes, 'duplicate_home')
        require(name not in self.values, 'home_name_in_use')
        require(offset % 8 == 0 and 0 <= offset <= frame-8, 'home_bounds')
        require(offset not in self.homes.values(), 'overlapping_home')
        self.homes[name] = offset
        self.values[name] = None
        self.bits[name] = 0

    def _new_version(self, value):
        require(0 <= value < 2**64, 'scalar_range')
        self.version_counter += 1
        ver = self.version_counter
        self.versions[ver] = value
        return ver

    def _set(self, location, value, bits):
        self._check_destinations(location)
        self.values[location] = value
        self.bits[location] = bits

    def _check_destinations(self, *locations):
        for location in locations:
            require(not isinstance(self.values.get(location), Owner), 'overwrite_owner')

    def scalar(self, location, value):
        self._check_destinations(location)
        ver = self._new_version(value)
        self._set(location, Scalar(ver), value)
        self._boundary()
        return ver

    def clobber(self, *locations):
        self._check_destinations(*locations)
        for loc in locations:
            self._set(loc, None, 0xCCCCCCCCCCCCCCCC)
        self._boundary()

    def allocate(self, location, size, initialized=False):
        require(self.cursor is None, 'call_while_slot_open')
        require(size > 0, 'extent')
        self._check_destinations(location)
        require(self.next_base + size < 2**64, 'extent_wrap')
        rid = len(self.regions) + 1
        base = self.next_base
        self.next_base += (size + 31) & ~15
        self.regions[rid] = Region(base, size, size if initialized else 0, location)
        self._set(location, Owner(rid), base)
        self._boundary()
        return rid

    def move_owner(self, source, destination):
        owner = self.values.get(source)
        require(isinstance(owner, Owner), 'no_owner')
        require(not isinstance(self.values.get(destination), Owner), 'overwrite_owner')
        self.values[source] = None   # physical bits may remain unchanged
        self.values[destination] = owner
        self.bits[destination] = self.bits[source]
        self.regions[owner.region].owner_location = destination
        self._boundary()

    def borrow(self, owner_location, lo, hi, mode, base_location, len_location):
        owner = self.values.get(owner_location)
        require(isinstance(owner, Owner), 'no_owner')
        r = self.regions[owner.region]
        require(r.live and 0 <= lo <= hi <= r.size, 'view_bounds')
        require(mode in ('read', 'edit'), 'view_mode')
        live = [v for v in self.views.values() if v.live and v.region == owner.region]
        require(not live or (mode == 'read' and all(v.mode == 'read' for v in live)), 'view_conflict')
        require(mode != 'read' or hi <= r.prefix, 'view_uninitialized')
        require(base_location != len_location, 'view_pair_alias')
        self._check_destinations(base_location, len_location)
        vid = len(self.views) + 1
        self.views[vid] = View(owner.region, lo, hi, mode)
        self._set(base_location, Ptr(owner.region, self._new_version(lo), vid, 0), r.base + lo)
        self._set(len_location, ViewLength(vid, 0, hi-lo), hi-lo)
        self._boundary()
        return vid

    def _live_ptr(self, p):
        require(isinstance(p, Ptr), 'not_pointer')
        require(p.offset_version in self.versions, 'missing_value_version')
        v = self.views.get(p.anchor)
        require(v is not None and v.live and v.epoch == p.epoch, 'ended_anchor')
        r = self.regions[p.region]
        require(r.live and v.region == p.region, 'dead_or_wrong_region')
        return r, v, self.versions[p.offset_version]

    def pointer_at(self, view_id, offset_register, destination):
        v = self.views[view_id]
        require(v.live, 'ended_anchor')
        scalar = self.values.get(offset_register)
        require(isinstance(scalar, Scalar), 'not_scalar')
        off = self.versions[scalar.version]
        require(v.lo <= off <= v.hi, 'pointer_bounds')
        r = self.regions[v.region]
        self._set(destination, Ptr(v.region, scalar.version, view_id, v.epoch), r.base + off)
        self._boundary()

    def spill_ptr(self, source, home):
        require(home in self.homes, 'untyped_home')
        p = self.values.get(source)
        self._live_ptr(p)
        self._set(home, p, self.bits[source])
        self._boundary()

    def reload_part(self, home, destination):
        require(home in self.homes, 'untyped_home')
        value = self.values.get(home)
        require(isinstance(value, (Ptr, ViewLength)), 'inactive_or_wrong_cell_type')
        if isinstance(value, Ptr):
            self._live_ptr(value)
        else:
            v = self.views.get(value.anchor)
            require(v is not None and v.live and v.epoch == value.epoch, 'ended_anchor')
        self._set(destination, value, self.bits[home])
        self._boundary()

    def assemble_view(self, base_location, len_location):
        p = self.values.get(base_location)
        length = self.values.get(len_location)
        _, v, off = self._live_ptr(p)
        require(isinstance(length, ViewLength), 'not_view_length')
        require((length.anchor, length.epoch) == (p.anchor, p.epoch), 'crossed_view_pair')
        require(off == v.lo and length.length == v.hi-v.lo, 'view_pair_shape')
        require(self.bits[base_location] == self.regions[p.region].base + off, 'wrong_base_bits')
        require(self.bits[len_location] == length.length, 'wrong_length_bits')
        return p.anchor

    def spill_view(self, base_location, len_location, base_home, len_home):
        self.assemble_view(base_location, len_location)
        require(base_home in self.homes and len_home in self.homes and base_home != len_home, 'view_homes')
        # This two-store recipe has no parallel-move scratch. Do not overwrite
        # either source while another component is still waiting to be stored.
        require(not ({base_location, len_location} & {base_home, len_home}), 'view_spill_source_alias')
        self._check_destinations(base_home, len_home)
        self._set(base_home, self.values[base_location], self.bits[base_location])
        self._boundary()             # first store does not publish an assembled view
        self._set(len_home, self.values[len_location], self.bits[len_location])
        self._boundary()

    def store_byte(self, pointer_location, value):
        p = self.values.get(pointer_location)
        r, v, off = self._live_ptr(p)
        require(v.mode == 'edit' and v.lo <= off < v.hi, 'store_authority_or_bounds')
        require(self.bits[pointer_location] == r.base + off, 'wrong_pointer_bits')
        require(0 <= value <= 255, 'byte_range')
        r.data[off] = value
        if off == r.prefix:
            r.prefix += 1
        self._boundary()

    def read_byte(self, pointer_location):
        p = self.values.get(pointer_location)
        r, v, off = self._live_ptr(p)
        require(v.lo <= off < v.hi and off < r.prefix, 'read_bounds_or_initialization')
        require(self.bits[pointer_location] == r.base + off, 'wrong_pointer_bits')
        return r.data.get(off, 0)

    def end_view(self, view_id):
        v = self.views[view_id]
        require(v.live, 'already_ended')
        v.live = False
        v.epoch += 1
        for loc, val in list(self.values.items()):
            if isinstance(val, (Ptr, ViewLength)) and val.anchor == view_id:
                self.values[loc] = None  # retained physical bits are inactive
        self._boundary()

    def release(self, location):
        require(self.cursor is None, 'call_while_slot_open')
        owner = self.values.get(location)
        require(isinstance(owner, Owner), 'no_owner')
        r = self.regions[owner.region]
        require(not any(v.live and v.region == owner.region for v in self.views.values()), 'live_borrow')
        r.live = False
        r.owner_location = ''
        self.values[location] = None
        for loc, val in list(self.values.items()):
            if isinstance(val, Ptr) and val.region == owner.region:
                self.values[loc] = None
        self._boundary()

    def new_slots(self, name, n, size):
        require(self.cursor is None and name not in self.arrays and 1 <= n <= 8, 'slots_shape')
        base = self.next_base
        self.next_base += 16*n + 16
        self.arrays[name] = Slots(base, n, size, [None]*n, [0]*n, [0]*n, n)
        self._boundary()

    def weaken_prefix(self, name, m=0):
        a = self.arrays[name]
        require(0 <= m <= a.empty_prefix, 'strengthening_without_proof')
        a.empty_prefix = m
        self._boundary()

    def open_slot(self, name, index):
        a = self.arrays[name]
        require(self.cursor is None and a.live and 0 <= index < a.n, 'open_slot')
        self.cursor = Cursor(name, index, a.empty_prefix)
        self._boundary()
        return a.base + 16*index

    def _slot(self, tag_index=None, payload_index=None, commit_index=None, regs=('address','tag','payload')):
        require(self.cursor is not None, 'no_cursor')
        c = self.cursor
        require(len(set(regs)) == 3, 'slot_register_alias')
        for idx in (tag_index, payload_index, commit_index):
            require(idx is None or idx == c.index, 'crossed_slot_address')
        return self.arrays[c.array], c

    def put_open(self, owner_location, **recipe):
        a, c = self._slot(**recipe)
        owner = self.values.get(owner_location)
        require(a.entries[c.index] is None, 'slot_full')
        require(isinstance(owner, Owner), 'no_owner')
        r = self.regions[owner.region]
        require(r.size == a.size and r.prefix == r.size, 'slot_requires_full_init')
        require(not any(v.live and v.region == owner.region for v in self.views.values()), 'slot_live_borrow')
        a.payloads[c.index] = r.base
        # Commit transfers authority; preceding copied bits would not carry rights.
        a.tags[c.index] = 1
        a.entries[c.index] = owner.region
        self.values[owner_location] = None
        r.owner_location = f'slot:{c.array}:{c.index}'
        a.empty_prefix = 0          # general operation may forget prior occupancy
        self._boundary()

    def take_open(self, destination, **recipe):
        a, c = self._slot(**recipe)
        rid = a.entries[c.index]
        require(rid is not None, 'slot_empty')
        require(not isinstance(self.values.get(destination), Owner), 'overwrite_owner')
        a.tags[c.index] = 0
        a.entries[c.index] = None
        self._set(destination, Owner(rid), a.payloads[c.index])
        self.regions[rid].owner_location = destination
        self._boundary()

    def close_slot(self, advance=False):
        require(self.cursor is not None, 'no_cursor')
        c = self.cursor
        a = self.arrays[c.array]
        if advance:
            require(c.index == c.prior_prefix and a.entries[c.index] is None, 'empty_prefix_step')
            # A put while open reset the proof; it cannot manufacture prefix progress.
            require(all(r is None for r in a.entries[:c.index+1]), 'nonempty_prefix')
            a.empty_prefix = c.prior_prefix + 1
        else:
            a.empty_prefix = 0
        self.cursor = None
        self._boundary()

    def cleanup_slots(self, name):
        require(self.cursor is None, 'cleanup_open')
        self.weaken_prefix(name, 0)
        a = self.arrays[name]
        while a.empty_prefix < a.n:
            k = a.empty_prefix
            self.open_slot(name, k)
            full = a.entries[k] is not None
            if full:
                self.take_open('_cleanup_owner')
            self.close_slot(advance=True)
            if full:
                self.release('_cleanup_owner')
        self.free_slots(name)

    def free_slots(self, name):
        a = self.arrays[name]
        require(self.cursor is None and a.live, 'free_open_or_dead_slots')
        require(a.empty_prefix == a.n, 'all_empty_proof_missing')
        require(all(r is None for r in a.entries), 'concrete_nonempty_slots')
        a.live = False
        self._boundary()

    def check_concrete(self):
        counts = {rid:0 for rid,r in self.regions.items() if r.live}
        extents = []
        for rid,r in self.regions.items():
            if r.live:
                require(0 <= r.prefix <= r.size and r.base+r.size < 2**64, 'region_shape')
                extents.append((r.base, r.base+r.size))
        for loc,val in self.values.items():
            if isinstance(val, Owner):
                r = self.regions[val.region]
                require(r.live and r.owner_location == loc and self.bits[loc] == r.base, 'owner_concrete')
                counts[val.region] += 1
            elif isinstance(val, Ptr):
                r,_,off = self._live_ptr(val)
                require(self.bits[loc] == r.base+off, 'pointer_concrete')
            elif isinstance(val, ViewLength):
                v = self.views[val.anchor]
                require(v.live and v.epoch == val.epoch and self.bits[loc] == val.length == v.hi-v.lo, 'length_concrete')
            elif isinstance(val, Scalar):
                require(self.bits[loc] == self.versions[val.version], 'scalar_concrete')
        for name,a in self.arrays.items():
            if not a.live:
                continue
            extents.append((a.base,a.base+16*a.n))
            require(0 <= a.empty_prefix <= a.n, 'prefix_range')
            require(all(x is None for x in a.entries[:a.empty_prefix]), 'prefix_concrete')
            for i,rid in enumerate(a.entries):
                require(a.tags[i] == (rid is not None), 'tag_concrete')
                if rid is not None:
                    r = self.regions[rid]
                    require(r.live and r.size == a.size and r.prefix == r.size and a.payloads[i] == r.base, 'slot_payload_concrete')
                    require(r.owner_location == f'slot:{name}:{i}', 'slot_owner_location')
                    counts[rid] += 1
        require(all(n == 1 for n in counts.values()), 'unique_owner')
        extents.sort()
        require(all(extents[i][1] <= extents[i+1][0] for i in range(len(extents)-1)), 'extent_overlap')
        return True

# Conservative initial local-window effect rule. This is a rule-level experiment,
# not proof of actual A64 lowering or the future full compiler's correspondence.
EXTERNAL = frozenset({'shared_snapshot','shared_store','atomic','mailbox','mmio','barrier'})

def local_window(operations, bound=32):
    result=[]
    facts={}
    for pos,op in enumerate(operations):
        require(len(op)>=2, 'operation_shape')
        kind,key=op[:2]
        if pos % bound == 0:
            facts.clear()
        if kind in EXTERNAL:
            facts.clear()
            result.append(op)
        elif kind == 'pure':
            if key not in facts:
                facts[key]=len(result)
                result.append(op)
        else:
            raise Reject('unknown_effect_class')
    return result
