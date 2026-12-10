#!/usr/bin/env python3
# Run one function of the original Xbox 360 default.xex, to check a port against it (board row F6a).
# The code that runs is the player's own unpacked image; nothing of it is kept in the repo.
#
#   from ppcrun import Xex
#   x = Xex()                                   # GTA4_IMAGE = the unpacked XEX image (see README.md here)
#   obj = x.alloc(0x400)                        # zeroed memory for a struct
#   x.w32(obj + 0x58, 3)
#   x.call(0x8230BD38, obj, 0, 0, 0, stubs={0x82211610: 0})
#   x.r32(obj + 0x58), x.calls                  # results, and every stubbed call made
#
# How it works: each instruction is lifted to p-code by Ghidra's own SLEIGH description of the CPU (the
# `pypcode` package, language PowerPC:BE:64:64-32addr: 64-bit registers, 32-bit addresses, as on the 360),
# and the p-code is run here. So an instruction means here exactly what it means in Ghidra.
# - The image is at its own addresses (base 0x82000000); a stack and a heap sit above it. Writes go to a
#   copy: the image file is never changed.
# - Functions in `stubs` are not run: the call returns at once with r3 (or f1, for a float) set to the
#   stub's value, or to what the stub returns when it is a function (it gets this Xex and can read and write
#   registers and memory). Every stubbed call is logged in `calls` as (address, r3..r6, f1).
# - The compiler's register save and restore helpers (0x8298EAxx-0x8298EBxx) are real code and just run.
# Limits, write them in the port notes when they matter:
# - Trap instructions (tw, twi, td, tdi) are evaluated: one whose condition holds stops the run with an error.
# - VMX128 (the 360's own vector instructions) is not in Ghidra's description: running one is an error, unless
#   `patches` does it in Python for that address.
# - Two things SLEIGH lifts wrongly are done here instead (`_float_special`): fused multiply-add (fmadd,
#   fmsub, fnmadd, fnmsub and their single forms), which it lifts as a multiply then an add, rounded twice
#   where the CPU rounds once (a NaN operand comes out as it is, frA's first, and fnmadd / fnmsub do not negate a
#   NaN; an invalid one is the default NaN, sign clear); and fctiw / fctid, which it lifts as cutting toward zero
#   where the CPU rounds by its mode (to nearest, ties to even: the mode is taken to be the default). fctiwz /
#   fctidz (toward zero) are done here too: SLEIGH wraps a value out of range and gives 0 for NaN, where the CPU
#   saturates and gives the most negative integer.
# - Integer record forms (the dot): CR0 is set here from the 64-bit result and XER[SO] (see `_record_form`), since
#   SLEIGH's CR0 is missing for some (sradi.) and sets SO on the divides with OE clear. Floating-point record forms
#   (CR1) are not kept.
# - Anything the game sets up at run time (globals, pools, singletons) is whatever the image holds at load.
#   Set it with w32 / wf32 before the call, or stub the function that reads it.
import os, re, struct, math
import sys
# Everyone runs the checks on the same tools (tools/xbox360-re/requirements.txt), so they all get the same answers.
# Python before 3.14 quiets a signaling NaN in struct's float conversions (7fbadeea comes back 7ffadeea), which hands
# the exe a different input than the port gets and makes a right port look wrong.
if sys.version_info < (3, 14):
    sys.exit(f'ppcrun needs Python 3.14 or newer (this is {sys.version.split()[0]}): see tools/xbox360-re/requirements.txt')
from fractions import Fraction
import pypcode
from single_rounding import to_single as _exact_single

BASE = 0x82000000
STACK_TOP = 0x70100000
HEAP = 0x40000000
RETURN = 0x7FFF0000  # the LR the called function gets: reaching it ends the run
LANG = 'PowerPC:BE:64:64-32addr'
OP = pypcode.OpCode
PAGE = 0x1000
FMT = {4: '>f', 8: '>d'}
# No longer changes anything: every float op gives the console's NaNs on any host (a NaN operand picked in frA, frB, frC
# order and quieted, a made NaN the default one, sign clear). Kept for the specs and checks that still set it.
DEFAULT_NAN = False
# A folder: when set, every instruction a run steps through is kept there with whether it went on to the next one, so
# coverage.py can tell which of a checked function's branches the checks took both ways (board row Z4a). One file per
# process, written as each call ends, so pool workers that exit without atexit still leave theirs.
COVERAGE = os.environ.get('PPCRUN_COVERAGE')
STUBLOG = os.environ.get('PPCRUN_STUBLOG')   # a folder: one file per process listing `stubbed callee, call site` pairs
_stub_seen = set()
_seen, _new = set(), []


def _keep_coverage():
    if _new:
        # checker audit 2 M15: named by the RR row that ran (PPCRUN_COVERAGE_ROW, set by renderready_native.py), so
        # coverage.py credits a function only from its own row's runs, not from another row whose check ran it.
        with open(os.path.join(COVERAGE, f"{os.environ.get('PPCRUN_COVERAGE_ROW', '')}{os.getpid()}.txt"), 'a') as f:
            f.writelines(f'{pc:08X} {int(on)}\n' for pc, on in _new)
        _new.clear()


def _pack_float(size, x):
    """A float's bits at a varnode's size; past the single range it rounds as IEEE does (to the largest single or to
    infinity), where struct.pack would raise."""
    if size not in FMT:
        return 0
    try:
        return int.from_bytes(struct.pack(FMT[size], x), 'big')
    except OverflowError:
        import numpy
        with numpy.errstate(over='ignore'):
            return int.from_bytes(numpy.array([x], dtype='>f4').tobytes(), 'big')


class Stop(Exception):
    pass


_REGS = {}          # register name -> (offset, size) in `regs`, looked up once (the language never changes)
_fb = int.from_bytes
_NOMEM = {}         # the page table a step reads through when it may not skip `read` (see Xex._fast)
# `read` and `_page` methods whose answer for a page already in `ram` is that page's bytes and nothing else: with
# these, a compiled step reads such a page directly. ppcguest adds its own (they only add a fault for the null page,
# which is never in `ram`, and write tracking, which reads do not touch).
FAST_READ, FAST_PAGE, FAST_WRITE = set(), set(), set()


def _sx(x, bits):
    return x - (1 << bits) if x >> (bits - 1) else x


def _tdiv(x, y):
    """x / y truncated toward zero, as divw / divd give it, in integers: a float quotient is wrong past 2^53 (checker
    audit 2 L20: (2^62 + 1) / 1 gave 2^62)."""
    q = abs(x) // abs(y)
    return q if (x < 0) == (y < 0) else -q


def _trem(x, y):
    """The remainder that goes with _tdiv (the sign of x), in integers (math.fmod went through a float)."""
    return x - y * _tdiv(x, y)


def _made_nan(g, h):
    """The default QNaN for a NaN an op made (its host value `h`), through the output packer `g`; the change from the
    host's logged for RR_MADENAN (vmxpatch.made_nan)."""
    d = g(math.nan)
    if g(h) != d:
        import vmxpatch
        vmxpatch.made_nan('scalar fpu')
    return d


def _falu(c, a, n, b, nb, o):
    """The float p-code ops (and any op not handled), on input values `a` (size `n`) and `b` (size `nb`, None when
    there is no second input), for an output of size `o`: Xex._alu's float half, unchanged."""
    s = lambda x, b=8 * n: x - (1 << b) if x >> (b - 1) else x
    f = lambda v, k: struct.unpack(FMT[k], v.to_bytes(k, 'big'))[0]
    g = lambda x: _pack_float(o, x)
    if c == OP.FLOAT_INT2FLOAT: return g(float(s(a)))
    # frsp (and the single forms' narrowing): a signalling NaN comes out quieted, its top bits kept (Python 3.14's
    # conversion keeps it signalling).
    if c == OP.FLOAT_FLOAT2FLOAT: return g(f(a | (1 << 51 if n == 8 else 1 << 22) if math.isnan(f(a, n)) else a, n))
    fa = f(a, n)
    fb = f(b, nb) if b is not None else None
    # A NaN operand comes out as the CPU picks it (frA's, else the other's, quieted, sign kept), never as the host's
    # float unit does: Windows' Python adds and multiplies two NaNs to the second's (0x8253AB20's case 213), arm64's
    # picks a signalling one first. The PEM's order, as the fused ops below (frA, then frB, then frC).
    if c in (OP.FLOAT_ADD, OP.FLOAT_SUB, OP.FLOAT_MULT, OP.FLOAT_DIV) and o == n and (math.isnan(fa) or math.isnan(fb)):
        return (a if math.isnan(fa) else b) | (1 << 51 if n == 8 else 1 << 22)
    # A NaN the op makes itself (infinity x 0, infinity - infinity, infinity / infinity) is the CPU's default QNaN,
    # sign clear (0x7FF8000000000000, single 0x7FC00000), with or without DEFAULT_NAN: never the host's (x86's
    # has its sign set). PowerPC PEM for 32-bit implementations, Rev. 1, 3.3.1.7 and Figure 3-17 (pp. 3-21, 3-22):
    # "the QNaN generated has a sign bit of zero, an exponent field of all ones, and a highest-order fraction bit of one".
    if c in (OP.FLOAT_ADD, OP.FLOAT_SUB, OP.FLOAT_MULT) and not math.isnan(fa) and not math.isnan(fb):
        h = fa + fb if c == OP.FLOAT_ADD else fa - fb if c == OP.FLOAT_SUB else fa * fb
        if math.isnan(h): return _made_nan(g, h)
    if c == OP.FLOAT_DIV and math.isinf(fa) and math.isinf(fb): return _made_nan(g, fa / fb)
    if c == OP.FLOAT_ADD: return g(fa + fb)
    if c == OP.FLOAT_SUB: return g(fa - fb)
    if c == OP.FLOAT_MULT: return g(fa * fb)
    if c == OP.FLOAT_DIV: return g(fa / fb if fb else (math.copysign(math.inf, fa) * math.copysign(1, fb) if fa and not math.isnan(fa) else fa if math.isnan(fa) else math.nan))
    if c == OP.FLOAT_NEG: return g(-fa)
    if c == OP.FLOAT_ABS: return g(abs(fa))
    if c == OP.FLOAT_SQRT: return g(math.sqrt(fa) if fa >= 0 or math.isnan(fa) else math.nan)
    if c == OP.FLOAT_CEIL: return g(float(math.ceil(fa)) if math.isfinite(fa) else fa)
    if c == OP.FLOAT_FLOOR: return g(float(math.floor(fa)) if math.isfinite(fa) else fa)
    if c == OP.FLOAT_ROUND: return g(float(round(fa)) if math.isfinite(fa) else fa)
    if c == OP.FLOAT_TRUNC: return int(fa) if math.isfinite(fa) else 0
    if c == OP.FLOAT_NAN: return int(math.isnan(fa))
    if c == OP.FLOAT_EQUAL: return int(fa == fb)
    if c == OP.FLOAT_NOTEQUAL: return int(fa != fb)
    if c == OP.FLOAT_LESS: return int(fa < fb)
    if c == OP.FLOAT_LESSEQUAL: return int(fa <= fb)
    raise Stop(f'p-code op {c} not handled')


# Integer p-code ops as Python expressions on the inputs `a` and `b` (their values, masked to their sizes); `B` is the
# first input's size in bits, `M` its mask, `S` a signed reading (see Xex._alu, which these follow one for one).
_INT_EXPR = {
    OP.COPY: 'a', OP.INT_ADD: 'a + b', OP.INT_SUB: 'a - b', OP.INT_MULT: 'a * b',
    OP.INT_DIV: '(a // b if b else 0)', OP.INT_SDIV: '(_tdiv(_sx(a, B), _sx(b, B)) if b else 0)',
    OP.INT_REM: '(a % b if b else 0)', OP.INT_SREM: '(_trem(_sx(a, B), _sx(b, B)) if b else 0)',
    OP.INT_AND: 'a & b', OP.INT_OR: 'a | b', OP.INT_XOR: 'a ^ b',
    OP.INT_LEFT: '(a << b if b < B else 0)', OP.INT_RIGHT: '(a >> b if b < B else 0)',
    OP.INT_SRIGHT: '_sx(a, B) >> min(b, B - 1)', OP.INT_2COMP: '-a', OP.INT_NEGATE: '~a',
    OP.INT_EQUAL: 'int(a == b)', OP.INT_NOTEQUAL: 'int(a != b)', OP.INT_LESS: 'int(a < b)',
    OP.INT_LESSEQUAL: 'int(a <= b)', OP.INT_SLESS: 'int(_sx(a, B) < _sx(b, B))',
    OP.INT_SLESSEQUAL: 'int(_sx(a, B) <= _sx(b, B))', OP.INT_CARRY: 'int(a + b > M)',
    OP.INT_SCARRY: 'int(not -H <= _sx(a, B) + _sx(b, B) < H)', OP.INT_SBORROW: 'int(not -H <= _sx(a, B) - _sx(b, B) < H)',
    OP.INT_ZEXT: 'a', OP.INT_SEXT: '_sx(a, B)', OP.BOOL_NEGATE: 'int(not a)',
    OP.BOOL_AND: 'int(bool(a) and bool(b))', OP.BOOL_OR: 'int(bool(a) or bool(b))', OP.BOOL_XOR: 'int(bool(a) != bool(b))',
    OP.PIECE: '(a << N1) | b', OP.SUBPIECE: 'a >> (8 * b)', OP.POPCOUNT: "bin(a).count('1')", OP.LZCOUNT: 'B - a.bit_length()',
}


class _NoGen(Exception):
    pass


def _word_special(w):
    """True for the words Xex._float_special_w does itself (it answers True for exactly these, or raises)."""
    op = w >> 26
    if op in (48, 49, 52, 53) or op == 31 and (w >> 1) & 0x3FF in (535, 567, 663, 695):
        return True                                   # _single_load_store
    if op == 30 and (w >> 2) & 7 == 3:
        return True                                   # rldimi
    if op in (59, 63) and (w >> 1) & 0x1F in (28, 29, 30, 31):
        return True                                   # the fused multiply-adds
    return op == 63 and (w >> 1) & 0x3FF in (14, 814, 15, 815)   # fctiw, fctid, fctiwz, fctidz


def _gen(ops, pc):
    """One instruction's p-code as the source of a Python function `f(x, R, M)` (R the registers, M the page table a
    load may read directly) answering the next pc, exactly as Xex._exec_ops runs the same ops; None when the ops
    branch inside the instruction or use something _exec_ops would stop on (those keep running in _exec_ops).
    Exact shortcuts only: an integer op on constants is worked out here by the same expression, a temporary holding a
    constant is not kept, and a pure line (a register read or an integer op into a temporary) nothing reads is left
    out; memory accesses, writes and float ops always stay, in order."""
    lines, uniq, k = [], {}, [0]          # lines: (source, name it defines, pure)

    def tmp(prefix='t'):
        k[0] += 1
        return f'{prefix}{k[0]}'

    def rd(v):
        """An input as ('c', value) or ('e', a local's name), read where it stands in the op order."""
        sp, o, n = v.space.name, v.offset, v.size
        m = (1 << (8 * n)) - 1
        if sp == 'const':
            return 'c', o & m
        if sp == 'register':
            t = tmp()
            lines.append((f'{t} = R[{o}]' if n == 1 else f'{t} = _fb(R[{o}:{o + n}])', t, True))
            return 'e', t
        if sp == 'unique':
            if (o, n) in uniq:
                return uniq[(o, n)]
            for (o2, n2), (kind, v2) in uniq.items():   # a piece of a wider temporary, as Xex._rd finds it
                if o2 <= o and o + n <= o2 + n2:
                    sh = 8 * ((o2 + n2) - (o + n))
                    if kind == 'c':
                        return 'c', (v2 >> sh) & m
                    t = tmp()
                    lines.append((f'{t} = ({v2} >> {sh}) & {m}', t, True))
                    return 'e', t
            return 'c', 0
        if sp == 'ram':
            t = tmp()
            lines.append((f'{t} = _fb(x.read({o}, {n}))', t, False))
            return 'e', t
        raise _NoGen

    def lit(r):
        return f'({r[1]})' if r[0] == 'c' else r[1]

    def wr(v, r):
        sp, o, n = v.space.name, v.offset, v.size
        m = (1 << (8 * n)) - 1
        if sp == 'register':
            if r[0] == 'c':
                src = f'R[{o}] = {r[1] & m}' if n == 1 else f'R[{o}:{o + n}] = {(r[1] & m).to_bytes(n, "big")!r}'
            else:
                src = f'R[{o}] = ({r[1]}) & 255' if n == 1 else f'R[{o}:{o + n}] = (({r[1]}) & {m}).to_bytes({n})'
            lines.append((src, None, False))
        elif sp == 'unique':
            if r[0] == 'c':
                uniq[(o, n)] = ('c', r[1] & m)
            else:
                t = tmp('u')
                lines.append((f'{t} = ({r[1]}) & {m}', t, r[2] if len(r) > 2 else True))
                uniq[(o, n)] = ('e', t)
        elif sp == 'ram':
            e = repr((r[1] & m).to_bytes(n, 'big')) if r[0] == 'c' else f'(({r[1]}) & {m}).to_bytes({n})'
            lines.append((f'x.write({o}, {e})', None, False))
        else:
            raise _NoGen

    try:
        for op in ops:
            c, ins, out = op.opcode, op.inputs, op.output
            if c in (OP.BRANCH, OP.CALL):
                if ins[0].space.name == 'const':
                    return None
                lines.append((f'return {ins[0].offset & 0xFFFFFFFF}', None, False))
                break
            if c == OP.CBRANCH:
                if ins[0].space.name == 'const':
                    return None
                cond = rd(ins[1])
                if cond[0] == 'c':
                    if cond[1]:
                        lines.append((f'return {ins[0].offset & 0xFFFFFFFF}', None, False))
                        break
                    continue
                lines.append((f'if {cond[1]}: return {ins[0].offset & 0xFFFFFFFF}', None, False))
                continue
            if c in (OP.BRANCHIND, OP.CALLIND, OP.RETURN):
                t = rd(ins[0])
                lines.append((f'return {lit(t)} & 0xFFFFFFFF', None, False))
                break
            if c == OP.CALLOTHER:
                lines.append((f'x._callother({pc})', None, False))
                continue
            if c == OP.STORE:
                a, v = rd(ins[1]), ins[2]
                n = v.size
                d = rd(v)
                ta, td = tmp(), tmp()
                lines.append((f'{ta} = {lit(a)} & 0xFFFFFFFF', None, False))
                lines.append((f'{td} = ({lit(d)} & {(1 << (8 * n)) - 1}).to_bytes({n})', None, False))
                lines.append((f'p = x._wpages.get({ta} >> 12) if ({ta} & 4095) <= {PAGE - n} else None', None, False))
                lines.append((f'if p is not None: p[{ta} & 4095:({ta} & 4095) + {n}] = {td}', None, False))
                lines.append((f'else: x.write({ta}, {td})', None, False))
                continue
            if out is None:
                return None
            if c == OP.LOAD:
                a, n = rd(ins[1]), out.size
                ta, tv = tmp(), tmp()
                lines.append((f'{ta} = {lit(a)} & 0xFFFFFFFF', None, False))
                lines.append((f'p = M.get({ta} >> 12) if ({ta} & 4095) <= {PAGE - n} else None', None, False))
                lines.append((f'{tv} = _fb(p[{ta} & 4095:({ta} & 4095) + {n}]) if p is not None else _fb(x.read({ta}, {n}))', None, False))
                wr(out, ('e', tv))
                continue
            a = rd(ins[0])
            b = rd(ins[1]) if len(ins) > 1 else None
            n, nb, bits = ins[0].size, ins[1].size if len(ins) > 1 else 0, 8 * ins[0].size
            e = _INT_EXPR.get(c)
            if e is None:                     # float ops (and anything else): _falu, never left out
                e = f'_falu(OP.{c.name}, {lit(a)}, {n}, {lit(b) if b else None}, {nb}, {out.size})'
                if out.space.name == 'unique':
                    wr(out, ('e', e, False))
                else:
                    wr(out, ('e', e))
                continue
            e = re.sub(r'\b[abBMH]\b|\bN1\b', lambda m: {
                'a': lit(a), 'b': lit(b) if b else 'None', 'B': str(bits), 'M': str((1 << bits) - 1),
                'H': str(1 << (bits - 1)), 'N1': str(8 * nb)}[m.group()], e)
            if a[0] == 'c' and (b is None or b[0] == 'c'):
                wr(out, ('c', eval(e, globals())))       # the same expression, on constants
            else:
                wr(out, ('e', e))
        else:
            lines.append((f'return {pc + 4}', None, False))
    except _NoGen:
        return None
    keep, used = [], set()                    # leave out pure lines nothing later reads (each name is set once)
    for src, name, pure in reversed(lines):
        if pure and name not in used:
            continue
        keep.append(src)
        used.update(re.findall(r'\b[tu]\d+\b', src))
    return 'def f(x, R, M):\n    ' + '\n    '.join(reversed(keep)) + '\n'


# Integer instructions with a record form (the dot sets CR0), as (dest register field, OE) by the word `w`: X-form
# logical and shift ops and the XO-form arithmetic ones (their Rc is bit 0, their OE bit 10), srawi and sradi, the
# rotates, and addic. / andi. / andis. (which always record). None for any other word, and for a record bit on a
# word that is not one of these.
_X_RECORD = {28, 60, 444, 316, 124, 476, 284, 412, 24, 536, 792, 794, 27, 539, 26, 58, 954, 922, 986, 824}
_XO_RECORD = {266, 10, 138, 234, 202, 40, 8, 136, 232, 200, 104, 235, 75, 11, 233, 73, 9, 491, 459, 489, 457}


def _record_form(w):
    op = w >> 26
    rc = w & 1
    if op == 31:
        if not rc:
            return None
        xo10 = (w >> 1) & 0x3FF
        ra, rd = (w >> 16) & 31, (w >> 21) & 31
        if (w >> 2) & 0x1FF == 413:              # sradi (XS-form, its 9-bit XO at bits 2..10)
            return ra, 0
        if xo10 in _X_RECORD:
            return ra, 0
        if xo10 & 0x1FF in _XO_RECORD:
            return rd, (w >> 10) & 1
        return None
    if op == 13:                                  # addic. (always records)
        return (w >> 21) & 31, 0
    if op in (28, 29):                            # andi., andis. (always record); the destination is rA
        return (w >> 16) & 31, 0
    if op in (20, 21, 23) and rc:                 # rlwimi., rlwinm., rlwnm.
        return (w >> 16) & 31, 0
    if op == 30 and rc and (((w >> 2) & 7) in (0, 1, 2) or ((w >> 1) & 0xF) in (8, 9)):
        return (w >> 16) & 31, 0                  # rldicl, rldicr, rldic; rldcl, rldcr
    return None


class Xex:
    _ctx = None

    def __init__(self, image=None):
        """`image`: path of the unpacked XEX image (default: $GTA4_IMAGE), or b'' for no image (tests)."""
        if image == b'':
            self.image = b''
        else:
            image = image or os.environ.get('GTA4_IMAGE')
            if not image:
                raise SystemExit('set GTA4_IMAGE to the unpacked XEX image (see tools/xbox360-re/README.md)')
            self.image = open(image, 'rb').read()
        if Xex._ctx is None:
            Xex._ctx = pypcode.Context(LANG)
        self.ctx = Xex._ctx
        self.R = self.ctx.registers
        self.cache = {}
        self._steps = {}   # (pc, word) -> compiled step (see _step)
        self.reset()

    def reset(self):
        """Fresh registers and memory: the image as loaded, empty stack and heap."""
        self.ram = {}      # page number -> bytearray (copy on write over the image)
        self.regs = bytearray(0x10000)
        self.heap, self.calls, self.stubs = HEAP, [], {}

    # ---- memory (big-endian, as on the console) ----
    def _page(self, n, write):
        p = self.ram.get(n)
        if p is None:
            off = n * PAGE - BASE
            if 0 <= off < len(self.image):
                p = bytearray(self.image[off:off + PAGE].ljust(PAGE, b'\0'))
            else:
                p = bytearray(PAGE)
            self.ram[n] = p
        if write and self._wpages is not _NOMEM:
            self._wpages[n] = p     # a fast run's compiled stores write this page directly from now on (see _wpages)
        return p

    def read(self, a, n):
        out = bytearray()
        while n:
            a &= 0xFFFFFFFF
            o = a % PAGE
            k = min(n, PAGE - o)
            out += self._page(a // PAGE, False)[o:o + k]
            a, n = a + k, n - k
        return bytes(out)

    def write(self, a, b):
        b = bytes(b)
        while b:
            a &= 0xFFFFFFFF
            o = a % PAGE
            k = min(len(b), PAGE - o)
            self._page(a // PAGE, True)[o:o + k] = b[:k]
            a, b = a + k, b[k:]

    def alloc(self, n, align=16):
        a = (self.heap + align - 1) & ~(align - 1)
        self.heap = a + n
        self.write(a, bytes(n))
        return a

    def r8(self, a): return self.read(a, 1)[0]
    def r16(self, a): return struct.unpack('>H', self.read(a, 2))[0]
    def r32(self, a): return struct.unpack('>I', self.read(a, 4))[0]
    def s32(self, a): return struct.unpack('>i', self.read(a, 4))[0]
    def rf32(self, a): return struct.unpack('>f', self.read(a, 4))[0]
    def w8(self, a, v): self.write(a, struct.pack('>B', v & 0xFF))
    def w16(self, a, v): self.write(a, struct.pack('>H', v & 0xFFFF))
    def w32(self, a, v): self.write(a, struct.pack('>I', v & 0xFFFFFFFF))
    def wf32(self, a, v): self.write(a, struct.pack('>f', v))

    # ---- registers ----
    def _reg(self, name):
        r = _REGS.get(name)
        if r is None:
            v = self.R[name]
            r = _REGS[name] = v.offset, v.size
        return r

    def get(self, name):
        o, n = self._reg(name)
        return int.from_bytes(self.regs[o:o + n], 'big')

    def set(self, name, v):
        o, n = self._reg(name)
        self.regs[o:o + n] = (v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')

    def reg(self, n): return self.get(f'r{n}') & 0xFFFFFFFF
    def freg(self, n): return struct.unpack('>d', self.get(f'f{n}').to_bytes(8, 'big'))[0]
    def setf(self, n, v): self.set(f'f{n}', int.from_bytes(struct.pack('>d', v), 'big'))

    # ---- varnodes ----
    def _rd(self, v, uniq):
        sp, o, n = v.space.name, v.offset, v.size
        if sp == 'const':
            return o & ((1 << (8 * n)) - 1)
        if sp == 'register':
            return int.from_bytes(self.regs[o:o + n], 'big')
        if sp == 'unique':
            if (o, n) in uniq: return uniq[(o, n)]
            # A piece of a wider temporary (mulld reads the low 8 bytes of a 16-byte product): big-endian,
            # so a higher offset is a lower-order byte.
            for (o2, n2), val in uniq.items():
                if o2 <= o and o + n <= o2 + n2:
                    return (val >> (8 * ((o2 + n2) - (o + n)))) & ((1 << (8 * n)) - 1)
            return 0
        if sp == 'ram':
            return int.from_bytes(self.read(o, n), 'big')
        raise Stop(f'read from space {sp}')

    def _wr(self, v, val, uniq):
        sp, o, n = v.space.name, v.offset, v.size
        val &= (1 << (8 * n)) - 1
        if sp == 'register':
            self.regs[o:o + n] = val.to_bytes(n, 'big')
        elif sp == 'unique':
            uniq[(o, n)] = val
        elif sp == 'ram':
            self.write(o, val.to_bytes(n, 'big'))
        else:
            raise Stop(f'write to space {sp}')

    def _insn(self, pc):
        word = self.read(pc, 4)
        t = self.cache.get((pc, word))
        if t is None:
            tx = self.ctx.translate(word, pc, max_instructions=1)
            t = self.cache[(pc, word)] = [op for op in tx.ops if op.opcode != OP.IMARK]
        return t

    # ---- running ----
    def call(self, fn, *args, fargs=(), stubs=None, patches=None, max_insns=2_000_000):
        """Run `fn` with integer arguments in r3.. and float arguments in f1..; returns r3. `patches` maps an
        instruction's address to a Python function run in its place (it gets this Xex; the run goes on at the next
        instruction): the way to get past one Ghidra cannot lift, such as a VMX128 load or store."""
        self.stubs, self.calls = dict(stubs or {}), []
        patches = patches or {}
        for i, v in enumerate(args):
            # 32-bit arguments (negative ones as their 32 bits); a value past 32 bits is passed whole (a 64-bit one).
            self.set(f'r{3 + i}', v & 0xFFFFFFFF if -2**31 <= v <= 0xFFFFFFFF else v & (2**64 - 1))
        for i, v in enumerate(fargs):
            self.setf(1 + i, float(v))
        self.set('r1', STACK_TOP - 0x1000)
        self.set('LR', RETURN)
        fast, wpages, self._fast = self._fast, self._wpages, self._can_fast()
        self._wpages = self._new_wpages()
        try:
            return self._run(fn, patches, max_insns)
        finally:
            self._fast, self._wpages = fast, wpages
            if COVERAGE:
                _keep_coverage()

    def _run(self, fn, patches, max_insns):
        pc = fn
        for _ in range(max_insns):
            if pc == RETURN:
                return self.reg(3)
            if pc in self.stubs:
                s = self.stubs[pc]
                self.calls.append((pc, [self.reg(n) for n in range(3, 7)], self.freg(1)))
                if STUBLOG:
                    key = (pc, self.get('LR') & 0xFFFFFFFF)
                    if key not in _stub_seen:
                        _stub_seen.add(key)
                        with open(os.path.join(STUBLOG, f'{os.getpid()}.txt'), 'a') as f:
                            f.write(f'{key[0]:08X} {key[1]:08X}\n')
                v = s(self) if callable(s) else s
                if self._wpages is not _NOMEM:
                    self._wpages = {}
                if isinstance(v, float):
                    self.setf(1, v)
                elif v is not None:
                    self.set('r3', v & 0xFFFFFFFF)
                pc = self.get('LR') & 0xFFFFFFFF
                continue
            if pc in patches:
                patches[pc](self)
                pc += 4
                continue
            try:
                nxt = self._step(pc)
            except Stop as e:
                raise RuntimeError(f'{fn:08X}: stopped at {pc:08X}: {e}') from None
            if COVERAGE and (pc, nxt == pc + 4) not in _seen:
                _seen.add((pc, nxt == pc + 4))
                _new.append((pc, nxt == pc + 4))
            pc = nxt
        raise RuntimeError(f'{fn:08X}: did not return within {max_insns} instructions (at {pc:08X})')

    @staticmethod
    def _to_single(exact):
        """The float nearest an exact value, ties to even, worked out on the rational itself (single_rounding.py,
        F6c29b): going through a double would round twice. An underflow keeps its sign (-0.0 from below); past the
        largest finite single it gives that up to the midpoint with 2^128 and infinity from the midpoint on (the tie
        goes to the even infinity). A zero Fraction has no sign: +0.0, the callers keep their own zero sign."""
        return _exact_single(exact)

    @staticmethod
    def _single_to_double(word):
        """lfs: a single's bits widened to a double's as the CPU does: exact, a NaN's bits kept (not quieted)."""
        if (word >> 23) & 0xFF == 0xFF:
            return ((word >> 31) << 63) | (0x7FF << 52) | ((word & 0x7FFFFF) << 29)
        return int.from_bytes(struct.pack('>d', struct.unpack('>f', word.to_bytes(4, 'big'))[0]), 'big')

    @staticmethod
    def _double_to_single(d):
        """stfs: a double's bits narrowed to a single's as the CPU does (Power ISA Book I, Store Floating-Point
        Single): the high bits taken with no rounding and no NaN quieting; denormalised for small exponents."""
        e = (d >> 52) & 0x7FF
        if e > 896 or d & 0x7FFFFFFFFFFFFFFF == 0:
            return ((d >> 32) & 0xC0000000) | ((d >> 29) & 0x3FFFFFFF)
        if e >= 874:
            frac, exp = (1 << 52) | (d & ((1 << 52) - 1)), e - 1023
            while exp < -126:
                frac >>= 1
                exp += 1
            return ((d >> 63) << 31) | ((frac >> 29) & 0x7FFFFF)
        return (d >> 63) << 31          # too small to denormalise: the ISA leaves it undefined; the sign kept here

    def _single_load_store(self, w):
        """lfs, lfsu, lfsx, lfsux, stfs, stfsu, stfsx, stfsux as bit operations (SLEIGH goes through floats, which
        quiets a signalling NaN and rounds a narrowing). True if this was one."""
        op, t, a, b = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
        xo = (w >> 1) & 0x3FF
        if op in (48, 49, 52, 53):
            disp = w & 0xFFFF
            ea = ((self.reg(a) if a else 0) + (disp - 0x10000 if disp & 0x8000 else disp)) & 0xFFFFFFFF
            load, update = op in (48, 49), op in (49, 53)
        elif op == 31 and xo in (535, 567, 663, 695):
            ea = ((self.reg(a) if a else 0) + self.reg(b)) & 0xFFFFFFFF
            load, update = xo in (535, 567), xo in (567, 695)
        else:
            return False
        if load:
            self.set(f'f{t}', self._single_to_double(int.from_bytes(self.read(ea, 4), 'big')))
        else:
            self.write(ea, self._double_to_single(self.get(f'f{t}') & ((1 << 64) - 1)).to_bytes(4, 'big'))
        if update:
            self.set(f'r{a}', ea)
        return True

    def _float_special(self, pc):
        """Instructions SLEIGH lifts wrongly, done here. True if this was one."""
        return self._float_special_w(int.from_bytes(self.read(pc, 4), 'big'))

    def _float_special_w(self, w):
        op = w >> 26
        if self._single_load_store(w):
            return True
        if op == 30 and (w >> 2) & 7 == 3:
            # rldimi: the rotated rS into rA under the mask from mb to 63 - sh (SLEIGH's leaves rA as it was, which
            # made the CRT's fmod 0x82A02B48 wrong for |x| over its divisor).
            if w & 1:
                raise Stop('rldimi. (with its record bit) is not done')
            s, a = (w >> 21) & 31, (w >> 16) & 31
            sh = ((w >> 11) & 31) | ((w >> 1) & 1) << 5
            mb = ((w >> 6) & 31) | ((w >> 5) & 1) << 5
            me, m64 = 63 - sh, (1 << 64) - 1
            m = ((m64 >> mb) & (m64 << (63 - me))) if mb <= me else ((m64 >> mb) | (m64 << (63 - me))) & m64
            v = self.get(f'r{s}') & m64
            rot = ((v << sh) | (v >> (64 - sh))) & m64 if sh else v
            self.set(f'r{a}', (rot & m) | (self.get(f'r{a}') & ~m & m64))
            return True
        if op not in (59, 63):
            return False
        d, a, b, c = (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, (w >> 6) & 31
        xo5, xo10 = (w >> 1) & 0x1F, (w >> 1) & 0x3FF
        if xo5 in (28, 29, 30, 31):   # fmsub, fmadd, fnmsub, fnmadd: a * c -/+ b, rounded once
            fa, fb, fc = self.freg(a), self.freg(b), self.freg(c)
            nan = next((self.get(f'f{r}') | 1 << 51 for r in (a, b, c) if math.isnan(self.freg(r))), None)
            if nan is None and (math.isinf(fa) and fc == 0 or math.isinf(fc) and fa == 0 or
                                (math.isinf(fa) or math.isinf(fc)) and math.isinf(fb) and
                                (fa * fc > 0) != (fb > 0) ^ (xo5 in (28, 30))):
                nan = 0x7FF8000000000000          # an invalid operation: the default NaN, sign clear
            if nan is not None:
                # A NaN operand comes out as it is (frA's, else frB's, else frC's, quieted), single forms keeping
                # its top bits; fnmadd / fnmsub do not negate a NaN (Power ISA Book I, fnmadd: "QNaNs propagate
                # with no effect on their sign bit"; one an invalid operation makes has its sign clear).
                if op == 59:
                    nan &= ~((1 << 29) - 1)
                self.set(f'f{d}', nan)
                return True
            if xo5 in (28, 30):
                fb = -fb
            plain = fa * fc + fb
            if all(map(math.isfinite, (fa, fb, fc))):
                exact = Fraction(fa) * Fraction(fc) + Fraction(fb)
                if exact != 0:
                    try:
                        plain = self._to_single(exact) if op == 59 else float(exact)
                    except OverflowError:   # fmadd past the double range: the CPU (round to nearest) gives infinity
                        plain = math.inf if exact > 0 else -math.inf
                elif op == 59:
                    plain = struct.unpack('>f', struct.pack('>f', plain))[0]
            elif op == 59 and math.isfinite(plain):
                plain = struct.unpack('>f', struct.pack('>f', plain))[0]
            self.setf(d, -plain if xo5 in (30, 31) else plain)
            return True
        if op == 63 and xo10 in (14, 814, 15, 815):
            # fctiw, fctid: to an integer by the rounding mode; fctiwz, fctidz: toward zero. Both saturate, and NaN
            # gives the most negative integer (SLEIGH wraps out-of-range values and gives 0 for NaN). The word goes in
            # the low half sign-extended, as a real Xbox 360 does (hwvectors/fctiw*.txt; was zeros above it).
            fb = self.freg(b)
            n = 64 if xo10 in (814, 815) else 32
            lo, hi = -(1 << (n - 1)), (1 << (n - 1)) - 1
            to_int = math.trunc if xo10 in (15, 815) else round
            v = lo if math.isnan(fb) else max(lo, min(hi, to_int(fb) if math.isfinite(fb) else (hi if fb > 0 else lo)))
            self.set(f'f{d}', v & ((1 << 64) - 1))
            return True
        return False

    # Compiled steps: each instruction (by its address and word) is made once into a Python function doing what
    # _step_slow does for it: its p-code as straight Python (see _gen), or a call to the special case. A run uses them
    # when `_fast` is on (Xex.call / ppcguest's call_regs turn it on when the memory methods are the plain ones, see
    # _can_fast): loads from a page already in `ram` then read it directly, everything else goes through the same
    # methods as before. Off (an instance's own `read`, say, that logs every read, the fetch included), every step is
    # _step_slow, the code as it always was.
    _fast = False
    # Fast mode with the plain `write` (FAST_WRITE): the pages `_page` has already given out for a write, which a
    # compiled store then writes directly (a later write there would only fetch the same page again). Emptied after
    # every stub or hook, which may change anything; _NOMEM (never filled) otherwise.
    _wpages = _NOMEM

    def _can_fast(self):
        t, d = type(self), self.__dict__
        return t.read in FAST_READ and t._page in FAST_PAGE and 'read' not in d and '_page' not in d

    def _new_wpages(self):
        return {} if self._fast and type(self).write in FAST_WRITE and 'write' not in self.__dict__ else _NOMEM

    def _step(self, pc):
        if not self._fast:
            return self._step_slow(pc)
        a = pc & 0xFFFFFFFF
        p = self.ram.get(a >> 12) if a & 4095 <= PAGE - 4 else None
        return self._step_w(pc, _fb(p[a & 4095:(a & 4095) + 4]) if p is not None else _fb(self.read(pc, 4)))

    def _step_w(self, pc, w):
        """One compiled step of the word `w` at `pc` (fast mode only)."""
        f = self._steps.get((pc, w))
        if f is None:
            f = self._steps[(pc, w)] = self._compile(pc, w)
        return f(self, self.regs, self.ram)

    def _compile(self, pc, w):
        if _word_special(w):
            sls = self._compile_single(w, pc + 4)
            if sls is not None:
                return sls

            def special(x, R, M, w=w, nxt=pc + 4):
                x._float_special_w(w)
                return nxt
            return special
        word = w.to_bytes(4, 'big')
        ops = self.cache.get((pc, word))
        if ops is None:
            tx = self.ctx.translate(word, pc, max_instructions=1)
            ops = self.cache[(pc, word)] = [op for op in tx.ops if op.opcode != OP.IMARK]
        src = _gen(ops, pc)
        if src is None:
            body = lambda x, R, M, ops=ops: x._exec_ops(pc, ops)
        else:
            ns = {}
            exec(src, globals(), ns)
            body = ns['f']
        rec = _record_form(w)
        if rec is None:
            return body
        dest, oe = rec
        (so, sn), (vo, vn), (co, cn), (do, dn) = (self._reg(r) for r in ('xer_so', 'xer_ov', 'cr0', f'r{dest}'))
        sm, vm, cm = (1 << (8 * sn)) - 1, (1 << (8 * vn)) - 1, (1 << (8 * cn)) - 1

        def record(x, R, M):
            # as _step_slow's record form, its get / set on the register offsets
            so0, ov0 = _fb(R[so:so + sn]) & 1, _fb(R[vo:vo + vn]) & 1
            nxt = body(x, R, M)
            if not oe:
                R[so:so + sn] = (so0 & sm).to_bytes(sn, 'big')
                R[vo:vo + vn] = (ov0 & vm).to_bytes(vn, 'big')
            res = _fb(R[do:do + dn]) & ((1 << 64) - 1)
            sres = res - (1 << 64) if res >> 63 else res
            R[co:co + cn] = (((8 if sres < 0 else (4 if sres > 0 else 2)) | (_fb(R[so:so + sn]) & 1)) & cm).to_bytes(cn, 'big')
            return nxt
        return record

    def _compile_single(self, w, nxt):
        """_single_load_store's word `w` as a compiled step (None for other words): the same steps on the register
        offsets, a load reading a page already in `ram` directly."""
        op, t, a, b = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
        xo = (w >> 1) & 0x3FF
        if op in (48, 49, 52, 53):
            disp = w & 0xFFFF
            disp = disp - 0x10000 if disp & 0x8000 else disp
            ro, load, update = None, op in (48, 49), op in (49, 53)
        elif op == 31 and xo in (535, 567, 663, 695):
            ro, load, update = self._reg(f'r{b}')[0], xo in (535, 567), xo in (567, 695)
        else:
            return None
        ao, fo = self._reg(f'r{a}')[0], self._reg(f'f{t}')[0]
        assert self._reg(f'r{a}')[1] == self._reg(f'r{b}')[1] == self._reg(f'f{t}')[1] == 8

        def single(x, R, M):
            ea = ((_fb(R[ao:ao + 8]) & 0xFFFFFFFF if a else 0) +
                  (disp if ro is None else _fb(R[ro:ro + 8]) & 0xFFFFFFFF)) & 0xFFFFFFFF
            if load:
                p = M.get(ea >> 12) if ea & 4095 <= PAGE - 4 else None
                v = _fb(p[ea & 4095:(ea & 4095) + 4]) if p is not None else _fb(x.read(ea, 4))
                R[fo:fo + 8] = Xex._single_to_double(v).to_bytes(8, 'big')
            else:
                d = Xex._double_to_single(_fb(R[fo:fo + 8])).to_bytes(4, 'big')
                p = x._wpages.get(ea >> 12) if ea & 4095 <= PAGE - 4 else None
                if p is not None:
                    p[ea & 4095:(ea & 4095) + 4] = d
                else:
                    x.write(ea, d)
            if update:
                R[ao:ao + 8] = ea.to_bytes(8, 'big')
            return nxt
        return single

    def _callother(self, pc):
        """A CALLOTHER op at `pc`, as _exec_ops does it: a trap checked, a cache hint passed over, anything else stops."""
        if self._trap(pc) and not getattr(self, 'trap_pass', False):
            raise Stop(f'trap at {pc:08X} (tw/td condition met: a divide by zero or an assert in the game)')
        if self._is_trap(pc):
            return
        # Cache hints (dcbt, dcbtst: primary 31, extended 278 / 246) change nothing a program can see.
        w = self.r32(pc)
        if w >> 26 == 31 and (w >> 1) & 0x3FF in (278, 246):
            return
        raise Stop(f'unsupported instruction {self.read(pc, 4).hex()} (CALLOTHER)')

    def _step_slow(self, pc):
        if self._float_special(pc):
            return pc + 4
        w = int.from_bytes(self.read(pc, 4), 'big')
        rec = _record_form(w)
        if rec is None:
            return self._exec(pc)
        # A record form (integer, with its dot): CR0 is the 64-bit result's sign (LT 8, GT 4, EQ 2) and XER's SO
        # (bit 1). SLEIGH's own CR0 is not used: it is missing for some (sradi.) and, for the divides with OE clear,
        # it sets SO, which the CPU leaves alone (OE clear: SO and OV are not changed by the instruction).
        dest, oe = rec
        so0, ov0 = self.get('xer_so') & 1, self.get('xer_ov') & 1
        nxt = self._exec(pc)
        if not oe:
            self.set('xer_so', so0)
            self.set('xer_ov', ov0)
        res = self.get(f'r{dest}') & ((1 << 64) - 1)
        sres = res - (1 << 64) if res >> 63 else res
        self.set('cr0', (8 if sres < 0 else (4 if sres > 0 else 2)) | (self.get('xer_so') & 1))
        return nxt

    def _exec(self, pc):
        return self._exec_ops(pc, self._insn(pc))

    def _exec_ops(self, pc, ops):
        uniq, i, nxt = {}, 0, pc + 4
        while i < len(ops):
            op = ops[i]
            c, ins, out = op.opcode, op.inputs, op.output
            i += 1
            if c in (OP.BRANCH, OP.CALL):
                t = ins[0]
                if t.space.name == 'const':  # relative jump inside this instruction's p-code
                    i += t.offset - 1 if t.offset < 1 << 63 else t.offset - (1 << 64) - 1
                    continue
                return t.offset & 0xFFFFFFFF
            if c == OP.CBRANCH:
                if self._rd(ins[1], uniq):
                    t = ins[0]
                    if t.space.name == 'const':
                        off = t.offset if t.offset < 1 << 63 else t.offset - (1 << 64)
                        i += off - 1
                        continue
                    return t.offset & 0xFFFFFFFF
                continue
            if c in (OP.BRANCHIND, OP.CALLIND, OP.RETURN):
                return self._rd(ins[0], uniq) & 0xFFFFFFFF
            if c == OP.CALLOTHER:
                if self._trap(pc) and not getattr(self, 'trap_pass', False):
                    raise Stop(f'trap at {pc:08X} (tw/td condition met: a divide by zero or an assert in the game)')
                if self._is_trap(pc):
                    continue
                # Cache hints (dcbt, dcbtst: primary 31, extended 278 / 246) change nothing a program can see.
                w = self.r32(pc)
                if w >> 26 == 31 and (w >> 1) & 0x3FF in (278, 246):
                    continue
                raise Stop(f'unsupported instruction {self.read(pc, 4).hex()} (CALLOTHER)')
            if c == OP.STORE:
                a = self._rd(ins[1], uniq) & 0xFFFFFFFF
                v = ins[2]
                self.write(a, (self._rd(v, uniq) & ((1 << (8 * v.size)) - 1)).to_bytes(v.size, 'big'))
                continue
            if c == OP.LOAD:
                a = self._rd(ins[1], uniq) & 0xFFFFFFFF
                self._wr(out, int.from_bytes(self.read(a, out.size), 'big'), uniq)
                continue
            self._wr(out, self._alu(c, ins, out, uniq), uniq)
        return nxt

    def _is_trap(self, pc):
        w = int.from_bytes(self.read(pc, 4), 'big')
        op, xo = w >> 26, (w >> 1) & 0x3FF
        return op in (2, 3) or (op == 31 and xo in (4, 68))

    def _trap(self, pc):
        """tdi / twi / td / tw: SLEIGH leaves them as named operations; the condition is checked here."""
        if not self._is_trap(pc):
            return False
        w = int.from_bytes(self.read(pc, 4), 'big')
        op, to, ra = w >> 26, (w >> 21) & 31, (w >> 16) & 31
        word = op in (3,) or (op == 31 and (w >> 1) & 0x3FF == 4)
        bits = 32 if word else 64
        mask = (1 << bits) - 1
        a = self.get(f'r{ra}') & mask
        b = (w & 0xFFFF) - (0x10000 if w & 0x8000 else 0) if op in (2, 3) else self.get(f'r{(w >> 11) & 31}')
        b &= mask
        sa = a - (1 << bits) if a >> (bits - 1) else a
        sb = b - (1 << bits) if b >> (bits - 1) else b
        return bool((to & 16 and sa < sb) or (to & 8 and sa > sb) or (to & 4 and a == b) or (to & 2 and a < b) or (to & 1 and a > b))

    def _alu(self, c, ins, out, uniq):
        a = self._rd(ins[0], uniq)
        n = ins[0].size
        bits = 8 * n
        mask = (1 << bits) - 1
        s = lambda x, b=bits: x - (1 << b) if x >> (b - 1) else x
        b = self._rd(ins[1], uniq) if len(ins) > 1 else None
        if c == OP.COPY: return a
        if c == OP.INT_ADD: return a + b
        if c == OP.INT_SUB: return a - b
        if c == OP.INT_MULT: return a * b
        if c == OP.INT_DIV: return a // b if b else 0
        if c == OP.INT_SDIV: return _tdiv(s(a), s(b)) if b else 0
        if c == OP.INT_REM: return a % b if b else 0
        if c == OP.INT_SREM: return _trem(s(a), s(b)) if b else 0
        if c == OP.INT_AND: return a & b
        if c == OP.INT_OR: return a | b
        if c == OP.INT_XOR: return a ^ b
        if c == OP.INT_LEFT: return a << b if b < bits else 0
        if c == OP.INT_RIGHT: return a >> b if b < bits else 0
        if c == OP.INT_SRIGHT: return s(a) >> min(b, bits - 1)
        if c == OP.INT_2COMP: return -a
        if c == OP.INT_NEGATE: return ~a
        if c == OP.INT_EQUAL: return int(a == b)
        if c == OP.INT_NOTEQUAL: return int(a != b)
        if c == OP.INT_LESS: return int(a < b)
        if c == OP.INT_LESSEQUAL: return int(a <= b)
        if c == OP.INT_SLESS: return int(s(a) < s(b))
        if c == OP.INT_SLESSEQUAL: return int(s(a) <= s(b))
        if c == OP.INT_CARRY: return int(a + b > mask)
        if c == OP.INT_SCARRY: r = s(a) + s(b); return int(r < -(1 << (bits - 1)) or r >= 1 << (bits - 1))
        if c == OP.INT_SBORROW: r = s(a) - s(b); return int(r < -(1 << (bits - 1)) or r >= 1 << (bits - 1))
        if c == OP.INT_ZEXT: return a
        if c == OP.INT_SEXT: return s(a)
        if c == OP.BOOL_NEGATE: return int(not a)
        if c == OP.BOOL_AND: return int(bool(a) and bool(b))
        if c == OP.BOOL_OR: return int(bool(a) or bool(b))
        if c == OP.BOOL_XOR: return int(bool(a) != bool(b))
        if c == OP.PIECE: return (a << (8 * ins[1].size)) | b
        if c == OP.SUBPIECE: return a >> (8 * b)
        if c == OP.POPCOUNT: return bin(a).count('1')
        if c == OP.LZCOUNT: return bits - a.bit_length()
        # floating point: values are IEEE bit patterns of their varnode's size
        f = lambda v, k: struct.unpack(FMT[k], v.to_bytes(k, 'big'))[0]
        o = out.size
        g = lambda x: _pack_float(o, x)
        if c == OP.FLOAT_INT2FLOAT: return g(float(s(a)))
        # frsp (and the single forms' narrowing): a signalling NaN comes out quieted, its top bits kept (Python 3.14's
        # conversion keeps it signalling).
        if c == OP.FLOAT_FLOAT2FLOAT: return g(f(a | (1 << 51 if n == 8 else 1 << 22) if math.isnan(f(a, n)) else a, n))
        fa = f(a, n)
        fb = f(b, ins[1].size) if b is not None else None
        # A NaN operand comes out as the CPU picks it (frA's, else the other's, quieted, sign kept), never as the host's
        # float unit does: Windows' Python adds and multiplies two NaNs to the second's (0x8253AB20's case 213), arm64's
        # picks a signalling one first. The PEM's order, as the fused ops below (frA, then frB, then frC).
        if c in (OP.FLOAT_ADD, OP.FLOAT_SUB, OP.FLOAT_MULT, OP.FLOAT_DIV) and o == n and (math.isnan(fa) or math.isnan(fb)):
            return (a if math.isnan(fa) else b) | (1 << 51 if n == 8 else 1 << 22)
        # A NaN the op makes itself (infinity x 0, infinity - infinity, infinity / infinity) is the CPU's default QNaN,
        # sign clear (0x7FF8000000000000, single 0x7FC00000), with or without DEFAULT_NAN: never the host's (x86's
        # has its sign set). PowerPC PEM for 32-bit implementations, Rev. 1, 3.3.1.7 and Figure 3-17 (pp. 3-21, 3-22):
        # "the QNaN generated has a sign bit of zero, an exponent field of all ones, and a highest-order fraction bit of one".
        if c in (OP.FLOAT_ADD, OP.FLOAT_SUB, OP.FLOAT_MULT) and not math.isnan(fa) and not math.isnan(fb):
            h = fa + fb if c == OP.FLOAT_ADD else fa - fb if c == OP.FLOAT_SUB else fa * fb
            if math.isnan(h): return _made_nan(g, h)
        if c == OP.FLOAT_DIV and math.isinf(fa) and math.isinf(fb): return _made_nan(g, fa / fb)
        if c == OP.FLOAT_ADD: return g(fa + fb)
        if c == OP.FLOAT_SUB: return g(fa - fb)
        if c == OP.FLOAT_MULT: return g(fa * fb)
        if c == OP.FLOAT_DIV: return g(fa / fb if fb else (math.copysign(math.inf, fa) * math.copysign(1, fb) if fa and not math.isnan(fa) else fa if math.isnan(fa) else math.nan))
        if c == OP.FLOAT_NEG: return g(-fa)
        if c == OP.FLOAT_ABS: return g(abs(fa))
        if c == OP.FLOAT_SQRT: return g(math.sqrt(fa) if fa >= 0 or math.isnan(fa) else math.nan)
        if c == OP.FLOAT_CEIL: return g(float(math.ceil(fa)) if math.isfinite(fa) else fa)
        if c == OP.FLOAT_FLOOR: return g(float(math.floor(fa)) if math.isfinite(fa) else fa)
        if c == OP.FLOAT_ROUND: return g(float(round(fa)) if math.isfinite(fa) else fa)
        if c == OP.FLOAT_TRUNC: return int(fa) if math.isfinite(fa) else 0
        if c == OP.FLOAT_NAN: return int(math.isnan(fa))
        if c == OP.FLOAT_EQUAL: return int(fa == fb)
        if c == OP.FLOAT_NOTEQUAL: return int(fa != fb)
        if c == OP.FLOAT_LESS: return int(fa < fb)
        if c == OP.FLOAT_LESSEQUAL: return int(fa <= fb)
        raise Stop(f'p-code op {c} not handled')


FAST_READ.add(Xex.read)
FAST_PAGE.add(Xex._page)
FAST_WRITE.add(Xex.write)
