#!/usr/bin/env python3
# The tu8guest Python API (Guest, GuestError, Regs) over ppcrun.py, the console-exact interpreter: the generic native
# checks (renderready_native.py and its kin) can run the game's code as the console computes it instead of on the
# recompiled exe (fused fmadds / vmaddfp, the console's vrsqrtefp / vrefp / frsqrte estimates, PPC NaNs, scalar
# denormals kept, vector lanes in non-Java mode: a denormal in or out is zero).
#
#   from ppcguest import Guest, GuestError, Regs
#   g = Guest()                         # GTA4_IMAGE = the unpacked TU8 image
#
# tu8guest's memory map is kept: the low 64 KB faults (GuestError, the case is dropped), every other untouched
# byte reads 0, the heap is at 0x40000000, the stack below 0x70400000, the PCR at 0x7FFF0000 (r13) with its TLS
# (0x7FFE0000) and thread (0x7FFD0000) words, and reset() gives back the image as tu8g_reset leaves it (the CRT's
# _cfltcvt_init run). Hooks catch direct and indirect calls (any branch to the address). A call to an address that
# is no function start (functions.csv) or outside the code faults, as the recompiled exe's call table does; kernel
# import thunks answer r3 = 0. Write tracking reports the bytes whose value changed during the call.
# A run past RR_MAX_INSNS (default 3,000,000) instructions raises Stalled (a GuestError: random memory can give a
# list that never ends); an instruction neither SLEIGH nor vmxpatch does raises Unsupported (also a GuestError, so a
# check drops the case; count them by class). A call still running at `deadline` (a time.monotonic() value, None for
# none; a check sets it per case) plus RR_INSN_US (default 20) microseconds for each instruction it ran raises Hung, a
# GuestError the check reports as a hang instead of dropping it: the instructions' own time is allowed for (a run
# that is only long ends at the instruction cap as before, 3M taking up to ~18 s here), so what it catches is time
# that went elsewhere, such as a hook looping on the answers it is given.
# ponytail: imports all answer 0 (tu8guest's few real ones, KeTlsGetValue and kin, are not done: the thunks carry
# only ordinals); add them when a check meets one.
import bisect, csv, math, os, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ppcrun import Xex, Stop, BASE, PAGE, RETURN
import pypcode
import ppcrun
import vmxpatch, vmx128dis

HEAP = 0x40000000
STACK_LO, STACK_HI = 0x70000000, 0x70400000
PCR, TLS, THREAD = 0x7FFF0000, 0x7FFE0000, 0x7FFD0000
CFLTCVT_INIT = 0x82A00D20
NULL_PAGES = 0x10000 // PAGE
FUNCS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'rust', 'docs', 'function-index',
                     'functions.csv')


class GuestError(RuntimeError):
    pass


class Unsupported(GuestError):
    pass


class Stalled(GuestError):
    pass


class Hung(GuestError):
    """A call that ran past the guest's wall-clock `deadline`."""


class _Fault(Exception):
    pass


class Regs:
    def __init__(self):
        self.gpr = [0] * 32
        self.fpr = [0.0] * 32
        self.vr = [[0] * 4 for _ in range(128)]
        self.lr = self.ctr = self.cr = self.xer = 0


# Vector unit, non-Java mode: a denormal lane read or made is zero (its sign kept).
def _flush(w):
    return w & 0x80000000 if w & 0x7F800000 == 0 else w


vmxpatch.nonjava()
vmxpatch.console()

VREFP = [(0x7FF800, 0x3E1), (0x783800, 0x3A7), (0x70EA00, 0x371), (0x6A0800, 0x340), (0x638800, 0x313),
         (0x5D6200, 0x2EA), (0x579000, 0x2C4), (0x520800, 0x2A0), (0x4CC800, 0x27F), (0x47CA00, 0x261),
         (0x430800, 0x245), (0x3E8000, 0x22A), (0x3A2C00, 0x212), (0x360800, 0x1FB), (0x321400, 0x1E5),
         (0x2E4A00, 0x1D1), (0x2AA800, 0x1BE), (0x272C00, 0x1AC), (0x23D600, 0x19B), (0x209E00, 0x18B),
         (0x1D8800, 0x17C), (0x1A9000, 0x16E), (0x17AE00, 0x15B), (0x14F800, 0x15B), (0x124400, 0x143),
         (0x0FBE00, 0x143), (0x0D3800, 0x12D), (0x0ADE00, 0x12D), (0x088400, 0x11A), (0x065000, 0x11A),
         (0x041C00, 0x108), (0x020C00, 0x106)]


def vrefp(b):
    """vrefp on one lane's bits, as the console (gta4_data::xenon::vrefp: izcarti's table, measured on Cell)."""
    s, e, m = b & 0x80000000, (b >> 23) & 0xFF, b & 0x7FFFFF
    if e == 0xFF:
        return b | 0x400000 if m else s
    if e == 0:
        return s | 0x7F800000
    if e >= 253:
        return s
    base, slope = VREFP[m >> 18]
    return s | (253 - e) << 23 | (base - slope * ((m >> 9) & 0x1FF))


def frsqrte(b):
    """frsqrte on a double's bits, as the console (gta4_data::xenon::frsqrte: Xenia's table)."""
    TABLE = (241, 216, 192, 168, 152, 136, 128, 112, 96, 76, 60, 48, 32, 24, 16, 8)
    EXP, QNAN = 0x7FF0000000000000, 0x7FF8000000000000
    if (b << 1) & (2**64 - 1) == 0:
        return b & 1 << 63 | EXP
    if b & EXP == EXP:
        return 0 if b == EXP else (QNAN if (b << 12) & (2**64 - 1) == 0 else b | QNAN)
    if b >> 63:
        return QNAN
    e, m = b >> 52, b & 0xFFFFFFFFFFFFF
    if e == 0:
        lz = 64 - m.bit_length()
        m = (m << (lz - 11)) & (2**64 - 1)
        e = 12 - lz
    i = ((m >> 49) & 7 | (e & 1) << 3) ^ 8
    return TABLE[i] << 44 | ((1022 - ((e - 1023) >> 1)) & 0x7FF) << 52


_base_make = vmxpatch.make


def _make(m, o):
    if m in ('vrefp', 'vrefp128'):
        d, b = vmxpatch.num(o[0]), vmxpatch.num(o[1])
        return lambda x: vmxpatch.setw(d, [vrefp(_flush(w)) for w in vmxpatch.words(b)])
    if m == 'vsel128' and len(o) == 3:
        # VMX128's vsel: vD the mask too (vA's bits where it is 0, vB's where 1).
        d, a, b = (vmxpatch.num(v) for v in o)
        return lambda x: vmxpatch.setw(d, [(p & ~c) | (q & c) for p, q, c in
                                           zip(vmxpatch.words(a), vmxpatch.words(b), vmxpatch.words(d))])
    W, setw, num = vmxpatch.words, vmxpatch.setw, vmxpatch.num
    B = lambda n: struct.pack('>4I', *W(n))
    setb = lambda d, b: setw(d, struct.unpack('>4I', bytes(b)))
    if m in ('lvlx128', 'lvrx128', 'stvlx', 'stvlx128', 'stvrx', 'stvrx128', 'lvsl', 'lvsr'):
        r, ra, rb = num(o[0]), num(o[1]), num(o[2])
        if m.startswith('lv') and m.endswith('128'):
            return _base_make(m[:-3], o)
        if m == 'lvsl':
            return lambda x: setb(r, range(vmxpatch.addr(x, ra, rb) & 15, (vmxpatch.addr(x, ra, rb) & 15) + 16))
        if m == 'lvsr':
            return lambda x: setb(r, range(16 - (vmxpatch.addr(x, ra, rb) & 15), 32 - (vmxpatch.addr(x, ra, rb) & 15)))

        def st(x, left=m.startswith('stvl')):
            # stvlx: the vector's first 16 - k bytes from ea to the block's end; stvrx: its last k bytes before ea.
            ea = vmxpatch.addr(x, ra, rb) & 0xFFFFFFFF
            k = ea & 15
            if left:
                x.write(ea, B(r)[:16 - k])
            elif k:
                x.write(ea & ~15, B(r)[16 - k:])
        return st
    if m in ('vspltisb', 'vspltish'):
        d, k = num(o[0]), int(o[1], 0)
        k = k - 32 if k >= 16 else k
        return lambda x: setb(d, struct.pack('>16b', *[k] * 16) if m == 'vspltisb' else struct.pack('>8h', *[k] * 8))
    if m in ('vsr', 'vsl'):
        # The whole register shifted by the low 3 bits of vB's last byte.
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        def f(x):
            v, n = int.from_bytes(B(a), 'big'), B(b)[15] & 7
            v = v >> n if m == 'vsr' else (v << n) & (2**128 - 1)
            setb(d, v.to_bytes(16, 'big'))
        return f
    if m == 'vspltb':
        # vspltb: byte k (0 the first in memory order) in all 16.
        d, s, k = num(o[0]), num(o[1]), int(o[2], 0)
        return lambda x: setb(d, [B(s)[k & 15]] * 16)
    if m in ('vslb', 'vaddubm'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        op = (lambda p, q: (p << (q & 7)) & 0xFF) if m == 'vslb' else (lambda p, q: (p + q) & 0xFF)
        return lambda x: setb(d, [op(p, q) for p, q in zip(B(a), B(b))])
    if m in ('vadduwm', 'vsubuwm', 'vxor', 'vxor128', 'vnor', 'vnor128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        op = {'vadduwm': lambda p, q: p + q, 'vsubuwm': lambda p, q: p - q, 'vxor': lambda p, q: p ^ q,
              'vnor': lambda p, q: ~(p | q)}[m.replace('128', '')]
        return lambda x: setw(d, [op(p, q) & 0xFFFFFFFF for p, q in zip(W(a), W(b))])
    if m in ('vupkhsb', 'vupkhsb128', 'vupklsb', 'vupklsb128'):
        d, b = num(o[0]), num(o[1])
        lo = 'l' in m[4:6]
        return lambda x: setb(d, struct.pack('>8h', *struct.unpack('>16b', B(b))[8 * lo:8 * lo + 8]))
    if m in ('vrfiz', 'vrfiz128', 'vrfin', 'vrfin128', 'vrfim', 'vrfim128', 'vrfip', 'vrfip128'):
        # Round each lane to an integer (toward zero, nearest even, down, up); NaNs quieted, infinities kept.
        d, b = num(o[0]), num(o[1])
        rnd = {'z': math.trunc, 'n': round, 'm': math.floor, 'p': math.ceil}[m[4]]
        def one(w):
            w = _flush(w)
            if w & 0x7F800000 == 0x7F800000:
                return w | 0x400000 if w & 0x7FFFFF else w
            v = struct.unpack('>f', struct.pack('>I', w))[0]
            r = float(rnd(v))
            return struct.unpack('>I', struct.pack('>f', math.copysign(r, v)))[0]
        return lambda x: setw(d, [one(w) for w in W(b)])
    if m == 'vupkd3d128' and int(o[2], 0) >> 2 in (1, 2):
        # Lane 3's word unpacked onto 3.0's bits: type 1 (NORMSHORT2) its two signed halves (high first), z 0, w 1.0;
        # type 2 (NORMPACKED32, 2_10_10_10) its signed 10-bit fields, w the top two bits on 1.0's. The most negative
        # field gives the quiet NaN 0x7FC00000.
        # ponytail: Xenia's reading (UNPACK_SHORT_2 / UNPACK_2101010, as gta4_data::physnamed), not proved on a console.
        d, b, t = num(o[0]), num(o[1]), int(o[2], 0) >> 2
        def lane(x, bits):
            x = ((x & (1 << bits) - 1) ^ 1 << bits - 1) - (1 << bits - 1)
            return 0x7FC00000 if x == -(1 << bits - 1) else (0x40400000 + x) & 0xFFFFFFFF
        def go(x):
            w = vmxpatch.words(b)[3]
            vmxpatch.setw(d, [lane(w >> 16, 16), lane(w, 16), 0, 0x3F800000] if t == 1 else
                          [lane(w, 10), lane(w >> 10, 10), lane(w >> 20, 10), 0x3F800000 + (w >> 30)])
        return go
    if m in ('vexptefp', 'vexptefp128'):
        # ponytail: the hardware's 2^x estimate taken as the exact 2^x rounded to single (as vmxpatch's vlogefp). The
        # console's own is vmx_estimates.vexptefp, which a spec's est_sites (estkey, kind 'e') runs at the sites it lists.
        d, b = num(o[0]), num(o[1])
        def ex(v):
            try:
                return v if v != v else vmxpatch.f32(2.0 ** v)
            except OverflowError:
                return math.inf
        return lambda x: vmxpatch.setf(d, [ex(v) for v in vmxpatch.floats(b)])
    if m in ('vctsxs', 'vcfpsxws128', 'vctuxs', 'vcfpuxws128'):
        # Each lane times 2^uimm to a signed (unsigned) word, toward zero, saturated; a NaN gives 0.
        d, b, k = num(o[0]), num(o[1]), int(o[2], 0)
        lo, hi = (-2**31, 2**31 - 1) if m in ('vctsxs', 'vcfpsxws128') else (0, 2**32 - 1)
        def cv(v):
            if v != v:
                return 0
            v *= 2.0 ** k
            return max(lo, min(hi, math.trunc(v) if math.isfinite(v) else (hi if v > 0 else lo))) & 0xFFFFFFFF
        return lambda x: setw(d, [cv(v) for v in vmxpatch.floats(b)])
    if m in ('mtvscr', 'mfvscr'):
        # The vector status word: non-Java mode throughout (what the game sets); mfvscr reads it as 0x10000.
        d = vmxpatch.num(o[0])
        return (lambda x: None) if m == 'mtvscr' else (lambda x: vmxpatch.setw(d, (0, 0, 0, 0x10000)))
    return _base_make(m, o)


vmxpatch.make = _make


_GF = []
_FPRS = struct.Struct('>' + 'd8x' * 31 + 'd')    # f0..f31, each 16 bytes after the last


def _gf(x):
    """(offset of r0, offset of f0): r0..r31 are eight-byte registers one after another, f0..f31 eight-byte registers
    16 bytes apart (each the first half of its vector-scalar register)."""
    if not _GF:
        (g0, _), (f0, _) = x._reg('r0'), x._reg('f0')
        for i in range(32):
            assert x._reg(f'r{i}') == (g0 + 8 * i, 8) and x._reg(f'f{i}') == (f0 + 16 * i, 8)
        _GF.extend((g0, f0))
    return _GF


def _decode(x, pc, w):
    # The 360's own VMX128 forms first: capstone reads a few of their words as later POWER vector instructions
    # (0x13EB20C7 lvx128 as vcmpequd).
    t = vmx128dis.decode(w) if w >> 26 in (4, 5, 6) else None
    if t:
        m, _, ops = t.partition(' ')
        ops = ops.split(';')[0]
        return m, [v.strip() for v in ops.split(',')] if ops.strip() else []
    return vmxpatch.decode(x, pc)

# Opcode 31 extended codes of the vector loads and stores (lvsl, lvsr, lvebx, lvehx, lvewx, lvx, stvebx, stvehx,
# stvewx, stvx, lvxl, stvxl, lvlx, lvrx, stvlx, stvrx, lvlxl, lvrxl, stvlxl, stvrxl).
_VX31 = {6, 38, 7, 39, 71, 103, 135, 167, 199, 231, 359, 487, 519, 551, 647, 679, 775, 807, 903, 935}
# No-ops here: sync / lwsync, eieio, isync, dcbf, dcbst, icbi (cache and ordering).
_NOP31 = {598, 854, 86, 54, 982}


class Guest(Xex):
    def __init__(self, dll=None, image=None):
        """`dll` is ignored (tu8guest's signature); `image` the unpacked TU8 image (default $GTA4_IMAGE)."""
        self.hooks, self._track, self._before, self._snap = {}, False, {}, None
        self.fill, self.filled = None, []
        self._running = self._in_hook = False
        self._vcache = {}
        self._hook_out = None   # (the Regs last given to a hook, VR then, its vector registers then): see _regs_out
        self._plain = {}    # (pc, word) -> compiled step, for the words _step does nothing of its own for (fast mode)
        self.max_insns = int(os.environ.get('RR_MAX_INSNS', 3_000_000))
        self.deadline = None    # time.monotonic() past which a running call raises Hung (None: no limit)
        self.insn_allow = float(os.environ.get('RR_INSN_US', 20)) * 1e-6   # added to it for each instruction run
        Xex.__init__(self, image)
        rows = list(csv.DictReader(open(FUNCS, newline='', encoding='utf-8')))
        self.starts = {int(r['address'], 16) for r in rows}
        self.code_end = max(int(r['address'], 16) + int(r['size']) for r in rows)
        self.w32(PCR + 0x00, TLS)
        self.w32(PCR + 0x100, THREAD)
        self.w32(THREAD + 0x14C, 1)
        try:
            self.call_regs(CFLTCVT_INIT, Regs())
        except GuestError as e:
            print(f'ppcguest: _cfltcvt_init: {e}', file=sys.stderr)
        self._snap = {n: bytes(p) for n, p in self.ram.items()}
        self.reset()

    # ---- memory ----
    def reset(self):
        Xex.reset(self)
        if self._snap is not None:
            self.ram = {n: bytearray(p) for n, p in self._snap.items()}
        vmxpatch.VR.clear()

    def _page(self, n, write):
        if n < NULL_PAGES:
            raise _Fault(f'access at {n * PAGE:#x} (the null page)')
        if self.fill is not None and n not in self.ram:
            # fill (renderready_native's snap knob): a page the case never seeded taken from a memory snapshot on
            # first touch (None: the usual zeros); `filled` lists them, for ours and for the clean-up.
            b = self.fill(n)
            if b is not None:
                self.ram[n] = bytearray(b)
                self.filled.append(n)
        p = Xex._page(self, n, write)
        if write and self._track and n not in self._before:
            self._before[n] = bytes(p)
        return p

    def read(self, a, n):
        try:
            return Xex.read(self, a, n)
        except _Fault as e:
            if self._running:
                raise
            raise GuestError(f'read {a:#x}: {e}') from None

    def write(self, a, b):
        try:
            Xex.write(self, a, b)
        except _Fault as e:
            if self._running and not self._in_hook:
                raise
            raise GuestError(f'write {a:#x}: {e}') from None

    def alloc(self, n, align=16):
        return Xex.alloc(self, n, max(align, 16))

    def _rw(fmt):
        size = struct.calcsize(fmt)
        return (lambda self, a: struct.unpack(fmt, self.read(a, size))[0],
                lambda self, a, v: self.write(a, struct.pack(fmt, v)))

    read_u8, write_u8 = _rw(">B")
    read_u16, write_u16 = _rw(">H")
    read_u32, write_u32 = _rw(">I")
    read_u64, write_u64 = _rw(">Q")
    read_f32, write_f32 = _rw(">f")
    read_f64, write_f64 = _rw(">d")
    del _rw

    def read_f32s(self, addr, n):
        return list(struct.unpack(f">{n}f", self.read(addr, 4 * n)))

    def write_f32s(self, addr, values):
        self.write(addr, struct.pack(f">{len(values)}f", *values))

    def has_function(self, addr):
        return addr in self.starts

    def write_struct(self, addr, fields):
        kinds = {"u8": ">B", "s8": ">b", "u16": ">H", "s16": ">h", "u32": ">I", "s32": ">i", "u64": ">Q",
                 "f32": ">f", "f64": ">d"}
        for off, spec in fields.items():
            self.write(addr + off, bytes(spec) if isinstance(spec, (bytes, bytearray))
                       else struct.pack(kinds[spec[0]], spec[1]))

    def track_writes(self, on=True):
        self._track = bool(on)
        if on:
            self._before = {}

    def writes(self, include_stack=False):
        out = []
        for n in sorted(self._before):
            old, new, base = self._before[n], self.ram[n], n * PAGE
            if old == new:
                continue
            i = 0
            while i < PAGE:
                if old[i] == new[i]:
                    i += 1
                    continue
                j = i
                while j < PAGE and old[j] != new[j]:
                    j += 1
                a = base + i
                if include_stack or not STACK_LO <= a < STACK_HI:
                    if out and out[-1][0] + len(out[-1][1]) == a:
                        out[-1] = (out[-1][0], out[-1][1] + bytes(new[i:j]))
                    else:
                        out.append((a, bytes(new[i:j])))
                i = j
        return out

    def imports_hit(self):
        return []

    # ---- hooks ----
    def hook(self, addr, fn):
        if fn is None:
            self.hooks.pop(addr, None)
        else:
            self.hooks[addr] = fn

    def unhook_all(self):
        self.hooks.clear()

    def stub(self, addr, r3=0, f1=None, log=None):
        def fn(regs):
            if log is not None:
                log.append(tuple(regs.gpr[3:11]))
            regs.gpr[3] = r3 & (2**64 - 1)
            if f1 is not None:
                regs.fpr[1] = f1
            return True
        self.hook(addr, fn)

    def hook_alloc(self, addr, size_reg=3, align_reg=None):
        def fn(regs):
            regs.gpr[3] = self.alloc(int(regs.gpr[size_reg] & 0xFFFFFFFF) or 1,
                                     int(regs.gpr[align_reg]) if align_reg is not None else 16)
            return True
        self.hook(addr, fn)

    def _regs_out(self, r, fresh=False):
        # as self.get(f'r{i}') and self.freg(i) for each register, all 32 at once (_gf)
        R, (g0, f0) = self.regs, _gf(self)
        r.gpr[:] = struct.unpack('>32Q', R[g0:g0 + 256])
        r.fpr[:] = _FPRS.unpack_from(R, f0)
        if fresh:
            # A new Regs: its vector registers are already [0, 0, 0, 0], what words() gives for one VR does not hold.
            # What it was given is kept (_hook_out) for _regs_in to see whether the hook changed any of it.
            VR = vmxpatch.VR
            for i, w in VR.items():
                if 0 <= i < 128:
                    r.vr[i][:] = w
            if self._hook_out is None or self._hook_out[1] != VR:
                self._hook_out = (None, dict(VR), [list(v) for v in r.vr])
            self._hook_out = (r,) + self._hook_out[1:]
        else:
            words = vmxpatch.words
            for i in range(128):
                r.vr[i][:] = words(i)
        r.lr, r.ctr = self.get('LR') & 0xFFFFFFFF, self.get('CTR') & 0xFFFFFFFF
        return r

    def _regs_in(self, r):
        # as self.set(f'r{i}', ...) and self.setf(i, ...) for each register, all 32 at once (_gf)
        R, (g0, f0) = self.regs, _gf(self)
        R[g0:g0 + 256] = struct.pack('>32Q', *[int(v) & 0xFFFFFFFFFFFFFFFF for v in r.gpr])
        pack = struct.pack_into
        fpr = r.fpr
        for i in range(32):
            pack('>d', R, f0 + 16 * i, float(fpr[i]))
        VR, out = vmxpatch.VR, self._hook_out
        if out is not None and out[0] is r and out[1] == VR and r.vr == out[2]:
            return      # a hook's Regs whose vector registers are still what VR (unchanged) gave it: nothing to store
        for i in range(128):
            v, cur = r.vr[i], VR.get(i)
            # Unchanged lanes (all zero for a register VR does not hold, or equal to VR's masked words) would store
            # the same words again: skipped.
            if v == [0, 0, 0, 0] if cur is None else tuple(v) == cur:
                continue
            w = tuple(int(v) & 0xFFFFFFFF for v in r.vr[i])
            if w != (0, 0, 0, 0) or i in VR:
                VR[i] = w

    # ---- calls ----
    def call(self, addr, *gpr, fpr=(), with_f1=False):
        r = Regs()
        for i, v in enumerate(gpr):
            r.gpr[3 + i] = v & (2**64 - 1)
        for i, v in enumerate(fpr):
            r.fpr[1 + i] = v
        self.call_regs(addr, r)
        return (r.gpr[3], r.fpr[1]) if with_f1 else r.gpr[3]

    # RR_PCCOV: the instructions a check's cases ran, for its report (None: not kept).
    seen_pcs = None

    def call_regs(self, addr, regs, keep_stack=False):
        if not keep_stack:
            regs.gpr[1], regs.gpr[13] = STACK_HI - 0x100, PCR
        self._regs_in(regs)
        self.set('LR', RETURN)
        pc = addr
        self._running = True
        fast, wpages, self._fast = self._fast, self._wpages, self._can_fast()
        self._wpages = self._new_wpages()
        # Fast mode with _step not replaced: a word _step has already compiled with nothing of its own to do (_plain) is
        # run here at once, after the same checks _step makes first; anything else goes through _step.
        inline = self._fast and type(self)._step is Guest._step and '_step' not in self.__dict__
        plain, end, fb = self._plain, self.code_end, int.from_bytes
        deadline, allow = self.deadline, self.insn_allow
        try:
            for n in range(self.max_insns):
                if pc == RETURN:
                    break
                if deadline is not None and not n & 0xFFF and time.monotonic() > deadline + n * allow:
                    raise Hung(f'{addr:#010x}: still running at the deadline after {n} instructions (at {pc:#010x})')
                if self.seen_pcs is not None:
                    self.seen_pcs.add(pc)
                fn = self.hooks.get(pc)
                if fn is not None:
                    # A hook can be slow where the code is not (a loop through the answers it is given): the deadline is
                    # checked at each one as well.
                    if deadline is not None and time.monotonic() > deadline + n * allow:
                        raise Hung(f'{addr:#010x}: still running at the deadline after {n} instructions (in the hook at {pc:#010x})')
                    r = self._regs_out(Regs(), fresh=True)
                    self._in_hook = True
                    try:
                        skip = fn(r)
                    finally:
                        self._in_hook = False
                        if self._wpages is not ppcrun._NOMEM:
                            self._wpages = {}
                    self._regs_in(r)
                    if skip:
                        pc = self.get('LR') & 0xFFFFFFFF
                        continue
                nxt = None
                if inline and BASE <= pc < end and not pc & 3:
                    ram = self.ram
                    p = ram.get(pc >> 12)
                    if p is not None:
                        f = plain.get((pc, fb(p[pc & 4095:(pc & 4095) + 4], 'big')))
                        if f is not None:
                            nxt = f(self, self.regs, ram)
                if nxt is None:
                    nxt = self._step(pc)
                # PPCRUN_COVERAGE: the same record ppcrun's own calls keep, for coverage.py (board row Z4a)
                if ppcrun.COVERAGE and (pc, nxt == pc + 4) not in ppcrun._seen:
                    ppcrun._seen.add((pc, nxt == pc + 4))
                    ppcrun._new.append((pc, nxt == pc + 4))
                pc = nxt
            else:
                raise Stalled(f'{addr:#010x}: no return within {self.max_insns} instructions (at {pc:#010x})')
        except _Fault as e:
            raise GuestError(f'{addr:#010x}: fault at {pc:#010x}: {e}') from None
        except Stop as e:
            if 'trap at' in str(e):
                raise GuestError(f'{addr:#010x}: {e}') from None
            raise Unsupported(f'{addr:#010x}: at {pc:#010x}: {e}') from None
        except pypcode.BadDataError:
            raise GuestError(f'{addr:#010x}: no instruction at {pc:#010x}') from None
        finally:
            self._running = False
            self._fast, self._wpages = fast, wpages
            if ppcrun.COVERAGE:
                ppcrun._keep_coverage()
        self._regs_out(regs)
        return regs

    def _step(self, pc):
        if not BASE <= pc < self.code_end:
            raise _Fault(f'run at {pc:#010x}, outside the code')
        if pc & 3:
            # A jump through a bad pointer to an address that is not a whole word: a fault, as one outside the code.
            raise _Fault(f'run at {pc:#010x}, not on a word')
        p = self.ram.get(pc >> 12) if self._fast else None
        w = int.from_bytes(p[pc & 4095:(pc & 4095) + 4] if p is not None else Xex.read(self, pc, 4), 'big')
        if p is not None:
            f = self._plain.get((pc, w))
            if f is not None:
                return f(self, self.regs, self.ram)
        op = w >> 26
        if op == 0 and w >> 24 == 1 and self.r32(pc + 8) == 0x7D6903A6 and self.r32(pc + 12) == 0x4E800420:
            # A kernel import thunk (its words still the loader's records): answered 0, as tu8guest's stubs.
            self.set('r3', 0)
            return self.get('LR') & 0xFFFFFFFF
        xo = (w >> 1) & 0x3FF
        if op in (4, 5, 6) or (op == 31 and xo in _VX31):
            return self._vector(pc, w)
        if op == 31 and xo in _NOP31:
            return pc + 4
        if op == 31 and xo == 1014:
            # dcbz (the 360's 128-byte form when rT is 1: dcbz128): the cache line zeroed.
            n = 128 if (w >> 21) & 31 == 1 else 32
            ra, rb = (w >> 16) & 31, (w >> 11) & 31
            ea = ((self.reg(ra) if ra else 0) + self.reg(rb)) & 0xFFFFFFFF & ~(n - 1)
            self.write(ea, bytes(n))
            return pc + 4
        if op == 63 and (w >> 1) & 0x1F == 26:
            # frsqrte: the console's estimate.
            d, b = (w >> 21) & 31, (w >> 11) & 31
            self.set(f'f{d}', frsqrte(self.get(f'f{b}') & (2**64 - 1)))
            return pc + 4
        if op == 31 and (w >> 1) & 0x3FF == 371:
            # mftb: the time base, one count on from the last read (a code's wait for a non-zero reading ends).
            self._tb = getattr(self, '_tb', 0) + 1
            self.set(f'r{(w >> 21) & 31}', self._tb)
            return pc + 4
        if self._fast:
            nxt = Xex._step_w(self, pc, w)
            if op and not (op == 19 and xo == 528 and w & 1):
                # Nothing above is done for this word, nor the check below (a thunk's word, op 0, is checked each time).
                self._plain[(pc, w)] = self._steps[(pc, w)]
        else:
            nxt = Xex._step(self, pc)
        if op == 19 and xo == 528 and w & 1 and nxt not in self.starts and nxt not in self.hooks:
            # bcctrl to an address no function starts at: the exe's call table has nothing there.
            raise _Fault(f'call to {nxt:#010x}, no function there')
        return nxt

    def _vector(self, pc, w):
        f = self._vcache.get((pc, w))
        if f is None:
            m, o = _decode(self, pc, w)
            if m is None:
                raise Stop(f'vector word {w:08x} not decoded')
            if m == 'mfocrf' or not m.startswith(('v', 'lv', 'stv', 'mtvscr', 'mfvscr')):
                return Xex._step(self, pc)
            try:
                g = vmxpatch.make(m, o)
            except (IndexError, ValueError) as e:
                raise Stop(f'instruction {m} {", ".join(o)} not read: {e!r}')
            if g is None:
                raise Stop(f'unsupported instruction {m} {", ".join(o)}')
            if m in vmxpatch.NAN_ORDER:
                g = vmxpatch.console_nan(g, m, o)
            if m.startswith('vcmp') and m.endswith('.'):
                f = lambda x, g=g: (g(x), x.set('cr6', vmxpatch.CR6[0]))
            else:
                f = g
            self._vcache[(pc, w)] = f
        f(self)
        return pc + 4


# Guest's read, write and _page only add the null page's fault and write tracking (done the first time _page gives
# out a page for a write): a compiled step may read a page already in ram, and write one _page has given out for a
# write, directly (ppcrun.FAST_READ, FAST_WRITE).
ppcrun.FAST_READ.add(Guest.read)
ppcrun.FAST_PAGE.add(Guest._page)
ppcrun.FAST_WRITE.add(Guest.write)
