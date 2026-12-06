# Runs the Xbox 360's vector instructions for ppcrun.py, which cannot lift them: `patches(x, ranges)` decodes every
# word in the given address ranges and returns ppcrun patches (address -> function) for the vector ones, each done
# here on a vector register file kept in this module. Covers the forms the population checks meet:
#   lvx/lvx128, stvx/stvx128, lvlx, lvrx, stvewx, vspltw(128), vspltisw, vaddfp, vsubfp, vmulfp128, vmaddfp, vand, vor,
#   vmaddfp128, vmaddcfp128, vmrghh, vmrghw, vmrglw, vcfux, vcfsx, vupkhsh, vmsum4fp128, vmsum3fp128, vlogefp, vrefp, vsel, vmr, vcmpgefp(.), vcmpequw., vminfp,
#   vmaxfp, vcmpgtfp, vcmpeqfp(.), vnmsubfp, vnmsubfp128,
#   vpermwi128, vrlimi128, vrsqrtefp, vspltisw128, vandc, vslw, vsrw, vupklsh, vsldoi(128), vperm, vcmpbfp,
#   vcmpequw128. (and the mfocrf that reads its cr6).
# ponytail: floating-point lanes are rounded once to single (vmaddfp fused: the exact product and sum, `fma`); the
# hardware's non-IEEE mode (denormals flushed) is modelled only after nonjava() (and in vminfp / vmaxfp).
# A vector word it does not know raises at once, naming it, so a check never runs past one unseen.
import math, os, struct, sys
from fractions import Fraction
import capstone
import vmx128dis

VR = {}
CR6 = [0]
md = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_64)



def dsum(xs):
    """The doubles summed plainly, left to right from +0."""
    s = 0.0
    for x in xs:
        s += x
    return s

def words(n):
    return VR.get(n, (0, 0, 0, 0))


def floats(n):
    return struct.unpack('>4f', struct.pack('>4I', *words(n)))


def setw(n, w):
    VR[n] = tuple(v & 0xFFFFFFFF for v in w)


def nonjava():
    """The vector unit in non-Java mode, as the console runs it: every denormal lane read (floats) or made (setf)
    is a zero of its sign. Once per process; ppcguest (renderready) and the checks that compare vector maths ask."""
    global floats, setf
    if getattr(floats, 'nonjava', False):
        return
    flush = lambda w: w & 0x80000000 if w & 0x7F800000 == 0 else w
    floats0, setf0 = floats, setf
    floats = lambda n: struct.unpack('>4f', struct.pack('>4I', *map(flush, words(n))))
    setf = lambda n, f: (setf0(n, f), setw(n, list(map(flush, words(n)))))
    floats.nonjava = True


def setf(n, f):
    VR[n] = struct.unpack('>4I', struct.pack('>4f', *[struct.unpack('>f', struct.pack('>f', v))[0] if abs(v) < 3.5e38 else v for v in f]))


def f32(v):
    try:
        return struct.unpack('>f', struct.pack('>f', v))[0]
    except OverflowError:
        return float('inf') if v > 0 else float('-inf')


def fma(p, q, r):
    """p * q + r rounded once to single (the vector unit's fused multiply-add): the exact sum, so a tie the double sum
    would make (a small r lost against the product) rounds the way the exact value lies."""
    d = p * q + r
    if not math.isfinite(d) or abs(d) >= 3.4e38:
        return f32(d)
    from ppcrun import Xex
    return Xex._to_single(Fraction(p) * Fraction(q) + Fraction(r)) if d else d


def reg(x, r):
    """An indexed form's rA: r0 there means 0."""
    return x.reg(r) & 0xFFFFFFFF if r else 0


def addr(x, ra, rb):
    """(rA|0) + rB: only rA = 0 reads as zero; rB is always the register (an epilogue's `li r0, -0x70; lvx128 v126,
    r1, r0` restores from r1 - 0x70)."""
    return reg(x, ra) + (x.reg(rb) & 0xFFFFFFFF)


def decode(x, a):
    w = x.r32(a)
    l = list(md.disasm(x.read(a, 4), a))
    # Capstone reads some VMX128 words of primary opcode 4 as other forms (0x119F5CB0 as `maddhd`): keep its reading
    # only when it is a vector one.
    if l and not ((w >> 26) == 4 and not l[0].mnemonic.startswith(('v', 'lv', 'stv', 'mfvscr', 'mtvscr'))):
        return l[0].mnemonic, [o.strip() for o in l[0].op_str.split(',')] if l[0].op_str else []
    t = vmx128dis.decode(w)
    if not t:
        return None, []
    m, _, ops = t.partition(' ')
    ops = ops.split(';')[0]          # the disassembler's note on what a multiply-add computes
    return m, [o.strip() for o in ops.split(',')] if ops.strip() else []


def num(s):
    return int(s.lstrip('vr'), 0)


def make(m, o):
    if m in ('lvx', 'lvx128'):
        d, ra, rb = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setw(d, struct.unpack('>4I', x.read(addr(x, ra, rb) & 0xFFFFFFF0, 16)))
    if m in ('stvx', 'stvx128'):
        s, ra, rb = num(o[0]), num(o[1]), num(o[2])
        return lambda x: x.write(addr(x, ra, rb) & 0xFFFFFFF0, struct.pack('>4I', *words(s)))
    if m == 'lvlx':
        d, ra, rb = num(o[0]), num(o[1]), num(o[2])
        def f(x):
            ea = addr(x, ra, rb) & 0xFFFFFFFF
            k = ea & 15
            data = x.read(ea, 16 - k) + bytes(k)
            setw(d, struct.unpack('>4I', data))
        return f
    if m == 'lvrx':
        d, ra, rb = num(o[0]), num(o[1]), num(o[2])
        def f(x):
            ea = addr(x, ra, rb) & 0xFFFFFFFF
            k = ea & 15
            data = bytes(16 - k) + (x.read(ea & 0xFFFFFFF0, k) if k else b'')
            setw(d, struct.unpack('>4I', data))
        return f
    if m == 'stvewx':
        s, ra, rb = num(o[0]), num(o[1]), num(o[2])
        def f(x):
            ea = addr(x, ra, rb) & 0xFFFFFFFC
            x.w32(ea, words(s)[(ea >> 2) & 3])
        return f
    if m in ('vspltw', 'vspltw128'):
        d, s, k = num(o[0]), num(o[1]), int(o[2], 0)
        return lambda x: setw(d, (words(s)[k],) * 4)
    if m == 'vspltisw':
        d, k = num(o[0]), int(o[1], 0)
        return lambda x: setw(d, (k,) * 4)
    if m == 'vspltisw128':     # the disassembler shows a vB operand before the immediate (5 bits, signed)
        d, k = num(o[0]), int(o[2], 0)
        k = k - 32 if 16 <= k < 32 else k
        return lambda x: setw(d, (k,) * 4)
    if m in ('vsrw', 'vsrw128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setw(d, [p >> (q & 31) for p, q in zip(words(a), words(b))])
    if m in ('vupklsh', 'vupklsh128'):
        # The last four halfwords, sign extended to words.
        d, b = num(o[0]), num(o[1])
        def f(x):
            hw = struct.unpack('>8h', struct.pack('>4I', *words(b)))[4:]
            setw(d, [v & 0xFFFFFFFF for v in hw])
        return f
    if m in ('vsldoi', 'vsldoi128'):
        # The 16 bytes of vA || vB from byte `sh`.
        d, a, b, sh = num(o[0]), num(o[1]), num(o[2]), int(o[3], 0)
        def f(x):
            cat = struct.pack('>8I', *words(a), *words(b))
            setw(d, struct.unpack('>4I', cat[sh:sh + 16]))
        return f
    if m in ('vperm', 'vperm128'):
        # Each byte of vD the byte of vA || vB that the low 5 bits of the same byte of vC pick.
        d, a, b, c = num(o[0]), num(o[1]), num(o[2]), num(o[3])
        def f(x):
            cat = struct.pack('>8I', *words(a), *words(b))
            ctl = struct.pack('>4I', *words(c))
            setw(d, struct.unpack('>4I', bytes(cat[k & 31] for k in ctl)))
        return f
    if m in ('vcmpbfp', 'vcmpbfp128'):
        # The bounds compare: bit 31 when not a <= b, bit 30 when not a >= -b (a NaN sets both).
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        def f(x):
            out = []
            for p, q in zip(floats(a), floats(b)):
                out.append((0 if p <= q else 0x80000000) | (0 if p >= -q else 0x40000000))
            setw(d, out)
        return f
    if m in ('vandc', 'vandc128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setw(d, [p & ~q & 0xFFFFFFFF for p, q in zip(words(a), words(b))])
    if m in ('vslw', 'vslw128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setw(d, [(p << (q & 31)) & 0xFFFFFFFF for p, q in zip(words(a), words(b))])
    if m in ('vaddfp', 'vaddfp128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setf(d, [f32(p + q) for p, q in zip(floats(a), floats(b))])
    if m in ('vsubfp', 'vsubfp128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setf(d, [f32(p - q) for p, q in zip(floats(a), floats(b))])
    if m in ('vmulfp128',):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setf(d, [f32(p * q) for p, q in zip(floats(a), floats(b))])
    if m == 'vmaddfp':
        d, a, c, b = num(o[0]), num(o[1]), num(o[2]), num(o[3])
        return lambda x: setf(d, [fma(p, q, r) for p, q, r in zip(floats(a), floats(c), floats(b))])
    if m == 'vnmsubfp':        # vD = -(vA * vC - vB)
        d, a, c, b = num(o[0]), num(o[1]), num(o[2]), num(o[3])
        return lambda x: setf(d, [-fma(p, q, -r) for p, q, r in zip(floats(a), floats(c), floats(b))])
    if m == 'vmaddfp128':      # vD = vA * vB + vD
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setf(d, [fma(p, q, r) for p, q, r in zip(floats(a), floats(b), floats(d))])
    if m == 'vnmsubfp128':     # vD = -(vA * vB - vD)
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setf(d, [-fma(p, q, -r) for p, q, r in zip(floats(a), floats(b), floats(d))])
    if m == 'vmaddcfp128':     # vD = vA * vD + vB
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setf(d, [fma(p, q, r) for p, q, r in zip(floats(a), floats(d), floats(b))])
    if m in ('vand', 'vand128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setw(d, [p & q for p, q in zip(words(a), words(b))])
    if m in ('vor', 'vor128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setw(d, [p | q for p, q in zip(words(a), words(b))])
    if m == 'vmrghh':
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        def f(x):
            ha = struct.unpack('>8H', struct.pack('>4I', *words(a)))
            hb = struct.unpack('>8H', struct.pack('>4I', *words(b)))
            h = [v for i in range(4) for v in (ha[i], hb[i])]
            setw(d, struct.unpack('>4I', struct.pack('>8H', *h)))
        return f
    if m in ('vmrghw', 'vmrghw128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setw(d, (words(a)[0], words(b)[0], words(a)[1], words(b)[1]))
    if m in ('vmrglw', 'vmrglw128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setw(d, (words(a)[2], words(b)[2], words(a)[3], words(b)[3]))
    if m in ('vupkhsh', 'vupkhsh128'):
        # The first four halfwords, sign extended to words.
        d, b = num(o[0]), num(o[1])
        def f(x):
            hw = struct.unpack('>8h', struct.pack('>4I', *words(b)))[:4]
            setw(d, [v & 0xFFFFFFFF for v in hw])
        return f
    if m in ('vcfsx', 'vcsxwfp128'):
        d, b, k = num(o[0]), num(o[1]), int(o[2], 0)
        return lambda x: setf(d, [f32(v / float(1 << k)) for v in struct.unpack('>4i', struct.pack('>4I', *words(b)))])
    if m == 'vcfux':
        d, b, k = num(o[0]), num(o[1]), int(o[2], 0)
        return lambda x: setf(d, [f32(v / float(1 << k)) for v in words(b)])
    if m == 'vmsum4fp128':
        # ponytail: the hardware's rounding of the four-lane dot product is not known; summed in double here, left to
        # right from +0 (`dsum`: Python 3.12's sum() of floats is compensated, which the Rust ports do not copy).
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setf(d, [f32(dsum(p * q for p, q in zip(floats(a), floats(b))))] * 4)
    if m == 'vmsum3fp128':
        # The console's three-lane dot product (gta4-nm's `Vd`): products exact in double, (x + z) + y, one rounding.
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        def f(x):
            p = [float(u) * float(w) for u, w in zip(floats(a)[:3], floats(b)[:3])]
            setf(d, [f32((p[0] + p[2]) + p[1])] * 4)
        return f
    if m in ('vlogefp', 'vlogefp128'):
        # ponytail: the hardware's log2 estimate taken as the exact log2 (minus infinity for 0, NaN below). The console's
        # own is vmx_estimates.vlogefp, which a check's est_sites (estkey, kind 'l') runs at the sites it lists.
        d, b = num(o[0]), num(o[1])
        def lg(v):
            if v != v or v < 0: return float('nan')
            if v == 0: return float('-inf')
            if v == float('inf'): return v
            return f32(math.log2(v))
        return lambda x: setf(d, [lg(v) for v in floats(b)])
    if m in ('vrefp', 'vrefp128'):
        # ponytail: the hardware's reciprocal estimate taken as the exact single 1 / x.
        d, b = num(o[0]), num(o[1])
        def rec(v):
            if v == 0.0:
                return float('inf') if struct.pack('>f', v)[0] < 0x80 else float('-inf')
            return f32(1.0 / v)
        return lambda x: setf(d, [rec(v) for v in floats(b)])
    if m in ('vsel', 'vsel128'):
        d, a, b, c = num(o[0]), num(o[1]), num(o[2]), num(o[3])
        return lambda x: setw(d, [(p & ~m_) | (q & m_) for p, q, m_ in zip(words(a), words(b), words(c))])
    if m == 'vmr':
        d, a = num(o[0]), num(o[1])
        return lambda x: setw(d, words(a))
    if m in ('vcmpgefp.', 'vcmpgtfp.', 'vcmpgtfp128.'):
        # The record forms: the compare, then cr6 all-true (8) / all-false (2).
        d, f = num(o[0]), make(m[:-1], o)
        def g(x):
            f(x)
            r = words(d)
            CR6[0] = (8 if all(r) else 0) | (2 if not any(r) else 0)
        return g
    if m == 'vcmpgefp':
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setw(d, [0xFFFFFFFF if p >= q else 0 for p, q in zip(floats(a), floats(b))])
    if m in ('vminfp', 'vminfp128', 'vmaxfp', 'vmaxfp128'):
        # As the console's vector unit (non-Java mode; gta4_data::xenon::vminfp_lane / vmaxfp_lane): a denormal
        # operand is a zero of its sign; a NaN lane gives that NaN quieted (vA's first); of +0 and -0, -0 is the smaller.
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        small = m.startswith('vmin')
        flush = lambda w: w & 0x80000000 if w & 0x7F800000 == 0 else w
        def pick(wp, wq):
            wp, wq = flush(wp), flush(wq)
            if _isnan(wp): return wp | 0x400000
            if _isnan(wq): return wq | 0x400000
            p, q = struct.unpack('>2f', struct.pack('>2I', wp, wq))
            if p == q: return (wp | wq) if small else (wp & wq)
            return wp if (p < q) == small else wq
        return lambda x: setw(d, [pick(wp, wq) for wp, wq in zip(words(a), words(b))])
    if m in ('vcmpgtfp', 'vcmpgtfp128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setw(d, [0xFFFFFFFF if p > q else 0 for p, q in zip(floats(a), floats(b))])
    if m == 'vpermwi128':
        # Each lane of vD the lane of vB the 2-bit field picks (x from bits 7-6 ... w from bits 1-0).
        d, b, perm = num(o[0]), num(o[1]), int(o[2], 0)
        lanes = [(perm >> 6) & 3, (perm >> 4) & 3, (perm >> 2) & 3, perm & 3]
        return lambda x: setw(d, [words(b)[k] for k in lanes])
    if m == 'vrlimi128':
        # vB turned left by `rot` words, its lanes the mask picks (8 x, 4 y, 2 z, 1 w) put into vD.
        d, b, mask, rot = num(o[0]), num(o[1]), int(o[2], 0), int(o[3], 0)
        def f(x):
            src = words(b)
            src = src[rot:] + src[:rot]
            cur = list(words(d))
            for k in range(4):
                if mask & (8 >> k):
                    cur[k] = src[k]
            setw(d, cur)
        return f
    if m in ('vrsqrtefp', 'vrsqrtefp128'):
        # The console's estimate from its table (gta4_data::xenon::vrsqrtefp).
        d, b = num(o[0]), num(o[1])
        return lambda x: setf(d, [vrsqrtefp(v) for v in floats(b)])
    if m in ('vcmpeqfp', 'vcmpeqfp128'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        return lambda x: setw(d, [0xFFFFFFFF if p == q else 0 for p, q in zip(floats(a), floats(b))])
    if m in ('vcmpeqfp.', 'vcmpeqfp128.'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        def f(x):
            r = [0xFFFFFFFF if p == q else 0 for p, q in zip(floats(a), floats(b))]
            setw(d, r)
            CR6[0] = (8 if all(r) else 0) | (2 if not any(r) else 0)
        return f
    if m in ('vcmpgtub', 'vcmpgtub.'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        rc = m.endswith('.')
        def f(x):
            pa = struct.pack('>4I', *words(a))
            pb = struct.pack('>4I', *words(b))
            r = bytes(0xFF if p > q else 0 for p, q in zip(pa, pb))
            setw(d, list(struct.unpack('>4I', r)))
            if rc:
                CR6[0] = (8 if all(r) else 0) | (2 if not any(r) else 0)
        return f
    if m == 'vcmpequb.':
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        def f(x):
            pa = struct.pack('>4I', *words(a))
            pb = struct.pack('>4I', *words(b))
            r = bytes(0xFF if p == q else 0 for p, q in zip(pa, pb))
            setw(d, list(struct.unpack('>4I', r)))
            CR6[0] = (8 if all(r) else 0) | (2 if not any(r) else 0)
        return f
    if m in ('vcmpequw.', 'vcmpequw128.'):
        d, a, b = num(o[0]), num(o[1]), num(o[2])
        def f(x):
            r = [0xFFFFFFFF if p == q else 0 for p, q in zip(words(a), words(b))]
            setw(d, r)
            CR6[0] = (8 if all(r) else 0) | (2 if not any(r) else 0)
        return f
    return None


# The reciprocal square root estimate's table, as gta4_data::xenon::vrsqrtefp and the oracle's x360_estimate.h have it.
RSQRTE = [0x0568B4FD, 0x04F3AF97, 0x048DAAA5, 0x0435A618, 0x03E7A1E4, 0x03A29DFE, 0x03659A5C, 0x032E96F8,
          0x02FC93CA, 0x02D090CE, 0x02A88DFE, 0x02838B57, 0x026188D4, 0x02438673, 0x02268431, 0x020B820B,
          0x03D27FFA, 0x03807C29, 0x033878AA, 0x02F97572, 0x02C27279, 0x02926FB7, 0x02666D26, 0x023F6AC0,
          0x021D6881, 0x01FD6665, 0x01E16468, 0x01C76287, 0x01AF60C1, 0x01995F12, 0x01855D79, 0x01735BF4]


def vrsqrtefp(v):
    b = struct.unpack('>I', struct.pack('>f', v))[0]
    neg, e, m = b >> 31, (b >> 23) & 0xFF, b & 0x7FFFFF
    if e == 0xFF:
        r = b | 0x400000 if m else (0x7FC00000 if neg else 0)
    elif e == 0:
        r = 0xFF800000 if neg else 0x7F800000
    elif neg:
        r = 0x7FC00000
    else:
        c = RSQRTE[((e & 1) << 4) | (m >> 19)]
        est = (((c << 10) & 0x3FFFC00) - (((m >> 9) & 1023) * (c >> 16))) & 0xFFFFFFFF
        adj = 0
        if est & 0x2000000 == 0:
            lz = 32 - (est & 0x1FFFFFF).bit_length()
            adj += 6 - lz
            est = (est << (lz - 6)) & 0xFFFFFFFF
        if est & 5 and est & 2:
            est += 4
        r = ((0x3F800000 + adj * 0x800000) & 0xFFFFFFFF) | ((est >> 2) & 0x7FFFFF)
        r = (r - ((((b >> 24) - 63) & 0xFFFFFFFF) << 23)) & 0xFFFFFFFF
    return struct.unpack('>f', struct.pack('>I', r))[0]


def console():
    """Kept for the scripts that ask for it: make() is the console's now."""


# The operands (by position) in the order the vector unit picks a NaN from (vA, vB, vC; vmsum's lanes in its summing
# order, the first operand's before the second's), for console_nan. vB is the field the manual names so: vmaddfp's
# and vnmsubfp's added term (`vmaddfp vD,vA,vC,vB` is vA x vC + vB). The VMX128 forms are taken as the same unit with
# the accumulator in vB's place (vmaddfp128 vD,vA,vB as vmaddfp vD,vA,vB,vD; vmaddcfp128 vD,vA,vB as vmaddfp
# vD,vA,vD,vB): no public manual gives their order.
NAN_ORDER = {
    'vaddfp': (1, 2), 'vaddfp128': (1, 2), 'vsubfp': (1, 2), 'vsubfp128': (1, 2), 'vmulfp128': (1, 2),
    'vmaddfp': (1, 3, 2), 'vnmsubfp': (1, 3, 2),        # vD = vA x vC + vB
    'vmaddfp128': (1, 0, 2), 'vnmsubfp128': (1, 0, 2),  # vD = vA x vB + vD
    'vmaddcfp128': (1, 2, 0),                           # vD = vA x vD + vB
    'vmsum4fp128': ((1, 2), (0, 1, 2, 3)), 'vmsum3fp128': ((1, 2), (0, 2, 1)),
    'vlogefp': (1,), 'vlogefp128': (1,), 'vexptefp': (1,), 'vexptefp128': (1,),   # vB's NaN quieted (PEM 3.2.5.2)
}


def _isnan(w):
    return w & 0x7F800000 == 0x7F800000 and w & 0x7FFFFF != 0


_MULTINAN, _MULTINAN_SEEN = os.environ.get('RR_MULTINAN'), []
_MADENAN, _MADENAN_SEEN = os.environ.get('RR_MADENAN'), set()


def made_nan(op):
    """RR_MADENAN=<file>: an op made a NaN whose host bits were not the console's default NaN, so the answer the
    harness gives differs from the one it gave before the made-NaN fix: the row (argv[1]) and op logged once each."""
    if _MADENAN and op not in _MADENAN_SEEN:
        _MADENAN_SEEN.add(op)
        open(_MADENAN, 'a').write(f'{sys.argv[1] if len(sys.argv) > 1 else "?"} {op}\n')


def console_nan(f, m, o):
    """`f`'s lanes with the console's NaNs. A lane with a NaN operand gives the first NaN in NAN_ORDER, quieted, its
    sign kept (the negating forms do not negate it), for every op and on any host: the host's own pick differs (x86
    Python adds and multiplies two NaNs to the second's, arm64 takes a signalling one first, a host fma negates
    vnmsubfp's vA / vC NaN, the dot products' host sum picks by its own order). A NaN the op made itself (no NaN
    operand: infinity x 0, infinity - infinity) is the default NaN 0x7FC00000 for every op: the host's own (x86
    0xFFC00000, arm64 0x7FC00000) and vnmsubfp's negated one never. ppcrun.DEFAULT_NAN changes nothing here.
    AltiVec PEM Rev. 3: 3.2.5.1 (precedence vA, vB, vC), 3.2.4.1 and 3.2.5.2 (an SNaN quieted), 3.2.5.3 (a QNaN kept
    whole), vnmsubfp on page 6-109 ("a QNaN result is not negated"), 3.2.4.2 and 3.2.5.5 (a made NaN 0x7FC00000);
    VSCR[NJ] changes only denormals (3.2.1.2)."""
    spec = NAN_ORDER[m]
    regs, lanes = (spec[0], spec[1]) if isinstance(spec[0], tuple) else (spec, None)
    d, src = num(o[0]), [num(o[i]) for i in regs]
    fused = len(regs) == 3
    dot = lanes is not None
    always = fused or dot

    def g(x):
        pre = [words(r) for r in src]
        f(x)
        out = list(words(d))
        for k in range(4):
            cand = [p[j] for j in lanes for p in pre] if lanes else [p[k] for p in pre]
            n = next((w for w in cand if _isnan(w)), None)
            # RR_MULTINAN=<file>: a fused op (vmaddfp / vnmsubfp forms) or a dot product whose lane has two different
            # NaN operands, so its answer rests on NAN_ORDER (PEM 3.2.5.1; the VMX128 forms' mapping is not in a
            # manual): the row (argv[1]) logged once.
            if _MULTINAN and always and not _MULTINAN_SEEN and len({w | 0x400000 for w in cand if _isnan(w)}) > 1:
                _MULTINAN_SEEN.append(1)
                open(_MULTINAN, 'a').write(f'{sys.argv[1] if len(sys.argv) > 1 else "?"} {m}\n')
            if n is not None:
                out[k] = n | 0x400000
            elif _isnan(out[k]):
                if out[k] != 0x7FC00000:
                    made_nan(m)
                out[k] = 0x7FC00000
        setw(d, out)
    return g


VECTOR = ('v', 'lv', 'stv')


def patches(x, ranges):
    out = {}
    last_cmp = False
    for lo, hi in ranges:
        for a in range(lo, hi, 4):
            m, o = decode(x, a)
            if m is None:
                w = x.r32(a)
                if (w >> 26) in (4, 5, 6) and w != 0:
                    raise ValueError(f'{a:08X}: vector word {w:08x} not decoded')
                continue
            if m.startswith('vcmp') and m.endswith('.'):
                last_cmp = True
            if m == 'mfocrf' and last_cmp:
                r = num(o[0])
                out[a] = lambda x, r=r: x.set(f'r{r}', CR6[0] << 4)
                continue
            if not m.startswith(VECTOR) or m in ('stw', 'stwx'):
                continue
            f = make(m, o)
            if f is None:
                raise ValueError(f'{a:08X}: {m} {", ".join(o)} not handled')
            if m in NAN_ORDER:
                f = console_nan(f, m, o)
            out[a] = f
    return out
