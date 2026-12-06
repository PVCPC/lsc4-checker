#!/usr/bin/env python3
# Check the rendering ports of board row RR (the functions the progress map showed as ready to port) against the
# game's own code, run natively with tu8guest (a local XenonRecomp build of TU8 with a ctypes binding; not in this
# repository). One generic harness for many small functions: each function has a spec below.
#
# Each case seeds blocks of random words (zeros, small numbers, floats, pointers to other blocks, fake function
# addresses, anything), passes the spec's arguments (pointers to blocks, words, floats), and runs the function with
# every call it makes answered by a hook: the direct callees the spec lists and the fake functions (each a recompiled
# function this check never runs, standing in for any function pointer the code may load and call). Each answer is a
# scripted word (r3, and the same bits as a single in f1) and words written at an argument + offset.
# Compared per case: the calls made (address, the spec's integer and float arguments), the bytes that changed in
# memory (the stack and the top 64 KB, where tu8guest reports no writes, left out) and the result (r3, or f1 as a single). Cases where the exe faults are dropped (a
# random pointer it follows into the unmapped low page); the count is printed.
# Ours: `examples/renderready_cases.rs`, same lines in, same answers out.
#
# usage: TU8GUEST=<dir with tu8guest.dll and tu8_image.bin> TU8GUEST_PY=<dir with tu8guest.py> python3
#        tools/xbox360-re/checks/renderready_native.py [function address ...]   (RR_CASES, default 2000; RR_SEED)
#    or, console-exact on ppcrun.py (ppcguest.py, the same API; the default when TU8GUEST is not set; the specs'
#        allowances ulp / tol / exe_math dropped, as RR_STRICT):
#        GTA4_IMAGE=<TU8 image> python3 tools/xbox360-re/checks/renderready_native.py [function address ...]
#    RR_CASE_SECS (whole seconds, default 5; a spec's case_secs, for a row whose cases are slow on their own): the
#        wall-clock limit on one case, on each side. The exe's limit also allows RR_INSN_US (default 20) microseconds
#        for each instruction it runs, so a case that is only long still ends at the instruction cap (a Stalled drop)
#        as before; what it catches is time spent elsewhere, such as a hook looping on its answers. A case still
#        running at the limit is stopped and reported as `HANG <function> case <n>` (n: its number in its seed's
#        stream, as RR_STATES / RR_REPLAY count them), the run goes on with the next case, and the function fails
#        (exit 1), its result line ending in `; <k> HUNG`. An exe hang is not compared or counted as dropped; ours
#        gets the line HUNG, which matches nothing. ponytail: a single hook call that never returns is not stopped
#        (RR_FN_TIMEOUT still ends the function in a run of several).
import math, os, random, re, struct, subprocess, sys

PPC = not os.environ.get('TU8GUEST')
if PPC:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    from ppcguest import Guest, GuestError, Regs, RETURN, Hung
    IMAGE = os.environ['GTA4_IMAGE']
else:
    home = os.environ['TU8GUEST']
    sys.path.insert(0, os.environ.get('TU8GUEST_PY', home))
    from tu8guest import Guest, GuestError, Regs
    IMAGE = os.path.join(home, 'tu8_image.bin')

if not PPC:
    class Hung(GuestError):
        """(ppcguest's; tu8guest has no wall-clock limit.)"""

# The wall-clock limit on one case, each side (see the usage above).
CASE_SECS = max(1, int(os.environ.get('RR_CASE_SECS') or 5))


class Dropped(GuestError):
    """A case a spec's drop_when turned away."""


IMAGE_BASE = 0x82000000
# Recompiled functions no spec calls: the fake function pointers seeded memory holds (hooked, never run).
FAKE_FNS = (0x82657F98, 0x82140000, 0x82140060)
# RR_CALLCOUNT=1: how many times the exe side reached each callee, printed after a function's line (is every path run?).
CALLCOUNT = {}
STACK_TOP = 0x703F0000
# Where lane i of a vector register sits in tu8guest's four words.
VR_LANE = (0, 1, 2, 3)
BLOCKS, BLOCK = 6, 0x400
F, INF = 0xFFFFFFFF, 0x7F800000
VECCONSTS = {0x831AB6F0: (F, F, F, 0), 0x831AB6D0: (0, 0, 0, 0x3F800000), 0x831AB780: (INF,) * 4, 0x831AB730: (INF,) * 4,
             0x831AB740: (F,) * 4, 0x831AB750: (F, 0, 0, 0), 0x831AB700: (0, F, 0, 0), 0x831AB6C0: (0, 0, F, 0),
             0x831AB6E0: (0, 0, 0, F), 0x831AB710: (0, F, F, F), 0x831AB6B0: (F, 0, F, F), 0x831AB720: (F, F, 0, F)}

# The specs. args: one letter per integer argument, r3 first: p a block, w any word, b 0 or 1, n 0..7, s a signed
# small number, Y a word 8..43, J a ped event code (726, 364, 329, 734, 1302, 1900, 0, 735, 707, 711, 942, 738, 2107, 2111), z 0, l a list (every word a pointer to a block), v the vtable block (every word a fake function), o a word offset 0..0x3C. floats: float arguments (f1..). calls: the direct callees {address: (integer args, float
# args)}; integer args as a tuple of register numbers logs those registers only (one the code leaves as it was
# is not compared). vt: what an indirect call passes (integer args, float args). globals: [(address, bytes, kind)] seeded:
# Two NaNs agree in an f1 result, call float arguments and float memory (the 'f' / 'F' / 'j' seeds, float_mem: [(address, size)],
# float_out: [(argument, offset, size)], answer_floats: {callee: [(offset, size)]}); nan_strict (or RR_NANSTRICT=1) compares their bits.
# ulp_floats: {callee: [float argument positions]}, ulp_mem: [(address, size)], ulp_out: [(argument, offset, size)]: the floats
# that come from a normalisation (bredclan 2026-11-14: plain 1 / sqrt where the console has its rsqrt estimate), where a
# result within `ulp_n` (default 1; not the spec-wide `ulp`) of the console's counts as a match; the run says how many cases needed it and the
# largest difference. Everything else is compared as before. ulp_flush (with ulp_floats): in those floats only, two values
# within 4 x the smallest normal float of each other (2^-124) also match: the vector unit's non-Java mode flushes
# denormal inputs, products and results to 0, which moves a sum by at most that; ours is plain maths (bredclan
# 2026-11-14: no flush helpers). The run counts those cases. With ulp_flush a call's shown bytes (show_mem, the words it
# sends) may also differ, word by word, only where one side is a denormal and the other a zero of either sign (the
# rendering manager, 2026-11-19: the vector unit's flush is keyed, not written in code); any other difference there still
# misses, and no ulp is widened. The run counts those words. ulp_terms: {callee: (terms, [float argument positions])},
# `terms(word, args)` giving each position's largest product term in magnitude (word(address) reads the case's starting
# memory, args its arguments): there a float within `ulp_terms_n` (default 4) ulp of that term matches, a dot product's
# error bound under a different summation (magpie 2026-11-14: the exe's one-rounding vmsum against a plain sum). The run
# says the largest difference in those ulp.
# rel_floats: {callee: [float positions]}: a place built from a normalised direction times a long distance (magpie
# 2026-11-14: the distant lights' queued places and their quads' corners), where each of those floats may differ by up
# to rel_tol (default 1e-4) x the size of the place (the largest of the named floats in that call, at least rel_floor,
# default 1e-3); the run reports the largest such difference relative to the place's size.
# scaled_ret / scaled_show / scaled_mem / scaled_arg (magpie 2026-11-15, the rendering manager's ruling): the words
# derived from a normalised vector (plain 1 / sqrt where the console has its rsqrt estimate: the root cause named in
# each spec line). scaled_ret: the f1 result; scaled_show: {callee: [handle addresses]}: the calls to that callee whose
# first logged integer is the word one of those addresses holds when the exe returns (all its calls with []) log derived
# float words (their show_mem bytes and float arguments). Each may differ from the console's by up to scaled_n (default 8) ulp of the largest
# input coordinate, at least scaled_floor (default 1e-5). The inputs are scaled_mem: [(address, size)] and
# scaled_arg: [(argument, offset, size)], read as floats from the case's starting memory. Every decision (which calls,
# their integer arguments, every other word) must still match exactly. The run says how many cases needed it and the
# largest difference as a share of the tolerance.
# scaled_out / rel_mem (the reviewer's 2026-11-15 ruling, the same helper): memory words a function writes from them.
# scaled_out: [(address, size)]: words (near-cancelling dots, normals' lanes) within the scaled tolerance above, its
# scale from the inputs the spec plants (scaled_mem / scaled_arg), not worked out per word. rel_mem: [(address, size)]:
# places (each range one place, its words the lanes), each word within rel_mem_tol (default 1e-4) x the place's size
# (the largest of the exe's lanes in magnitude), at least rel_mem_floor (default 10 m). Off unless a spec names them.
# scaled_div: [(address, size, divisor)] (the reviewer's 2026-11-15 ruling for the frustum's normals built from a short
# cross product): words as scaled_out, their tolerance widened by the largest input coordinate over the word's
# pre-normalisation length L, never narrowed: scaled tolerance x max(1, big / L). `divisor(end, init, args, k)` gives
# L for the range's word k from the exe's final floats (end(address)), the case's starting ones (init(address)) and
# the arguments. Off unless a spec names it.
# ulp_shown: {call number: [word numbers]}: as ulp_out for the memory a call's
# log shows (show_mem), in those words of that call only (the setters' values, which the exe builds on the vector unit).
# ulp_abs (with ulp_n): a float in those words also has to be within this absolute difference, so the bound is the
# tighter of the two (the reviewer's 2026-11-15 ruling for the interval shadows' light: 1e-5 or 4 ulp).
# ulp_words / word_bound (the rendering manager's 2026-11-21 rulings for 0x82273280's sun shadow; off unless a spec
# names them): per-word keys, each traced in its spec. ulp_words: [(address, size, n)]: those memory words within n ulp of
# the console's (n the word's own count: 3 ulp per normalisation stage the trace shows). word_bound: a spec callable
# `word_bound(end, init, args)` giving {word address: largest error}: end(address) reads the exe's final memory as a float,
# init(address) the case's starting memory, args the arguments. Each named word, both finite, matches within its bound
# (a word's traced unit error from the case's own terms, worked out by the spec). Both are checked before the other
# memory keys; every other word, every decision and every count is compared as before. The run says how many cases
# needed them and the largest error as a share of its key; RR_WORDS_WHY=1 prints the word a case missed on.
# queries: [callees] answering a question that cannot change during the call (the display's shape): their calls are left
# out of the compare (answer them per case with answer_tree or fixed).
# ret_bound (the rendering manager's 2026-11-20 ruling for 0x822AF520's score): a spec callable `ret_bound(word, args)`
# giving, from the case's starting memory (word(address)) and its arguments, the largest error allowed in the float
# result (f1): the result's sensitivity to the one input that differs by ruling (there the refined reciprocal estimate)
# times that input's ulp, with the spec's margin. A case whose results differ only there, by no more than its bound,
# goes on to the other keys with the exe's result in ours (a case that still misses then shows the exe's f1 as ours).
# Off unless a spec names it; the run says how many cases needed it and the largest error as a share of its bound.
# step_bound (the rendering manager's 2026-11-21 ruling for 0x82276718's fading lights): {callee: hook}, a spec
# callable `hook(word, answered, exe_calls, our_calls, k)` for a logged call k whose words differ: word(address) reads the
# case's starting memory, answered the answer each logged call got (in log order), exe_calls / our_calls the two call
# logs as tokens. It returns (gap, bound) when the only decision that differs in that call is a value the exe truncates
# landing one whole step off (the hook checks the step), gap being how far the value before truncation lies from the
# whole number and bound the most an estimate's carry can move it, both worked out from the case's own inputs; else
# None. A call within its bound takes the exe's integer arguments into ours; its floats then go through the other keys
# (rel_floats) and every other word is compared as before. Off unless a spec names it; the run prints each case that
# matched with it, with its calls' gaps and bounds.
# fields: [(argument, offset, kind)] seeded as globals are (most cases). chains: [(argument, [offsets], last, kind)]: a
# pointer chain through blocks from the argument, the word at its end + last seeded. 'w' random words, 'p' a pointer to a block, 'v' the vtable block, 'l' a list, 'e' a chain's last block (its +0 is 0), 'T' a TLS block whose +0x680.. is a block, 'C' a block whose 16-bit +4 is 1..3, 'f' floats, 'F' floats 0.5..2, 'Z' a word, half of them 0, 'H' a halfword 1..3, 'z' zeros, 'b' a byte 0/1, 'n' a word 0..7, 'o' word offsets 0..0x3C, 'N' a count about 128, 'O' an object (a block whose +0 is the vtable block), 'E' a pool of objects (slots' +0 the vtable block, a quarter free, count 0..8), 'L' a list of 8-byte entries led by objects, 'q' a block or (half of them) 0, 'V' a fresh block of small floats (-2..2;
# +0x80.. 0.5..2), 'B' a pointer to a fresh 4 KB block, 'k' one of halfwords 0..7, 'K' halfwords: two random top bits over 0..7, 'X' a table of fake functions, 'G' a pointer to a fresh 16 KB block, 'W' (argument) one of 32 KB, 'U' a climb type 103..122, 'Q' an entity class word (class bits 22..25 one of the five kinds), 'M' a frontend menu (16 KB, item count and cursor 0..19), 'A' the audio bank sets (set 0's +0x38B0 in a block), 'S' a section table ending in -1 (+0x674), 'P' a small
# pool (slots, zeroed flags, a handle of 0 its first slot). arg_values: {argument: [values]} most cases take. arg_always:
# {argument: [values]} every case takes. arg_sub: [(argument, offset)] a block's start at that offset. stack_args: [(offset, kind)] seeded at the entry r1 + offset. field_values: [(argument, offset, [values])]. float_range: (lo, hi)
# for the float arguments; keep_words (set by a builder on the case): words no random write lands on; no_writes: the answers write nothing (a recursion over the memory they would change); no_writes_for: {callee: reason}: that callee's answers never write the random word (the real
# callee cannot write through those pointers there); exe_math: ours built with
# the exe's arithmetic (feature exe-math; the ports themselves keep the console's); tol: the
# exe's known float differences allowed ({'denorm': True, 'abs': size, 'nan': True}, see close(); 'nan' alone: NaN words agree, for a signalling NaN copied through the float unit, which the exe quiets); zero_at: [offsets] cleared in
# every seeded block (list links, so lists through random blocks end). fields_always: fields seeded in every case. keeps_f1: callees whose answer leaves f1 (the caller keeps a float in
# it across the call). answers: the most random call answers a case
# gets (fewer, 12 by default; past them every call gives dflt). imports: kernel import thunks the exe's stubs answer 0
# unhooked (ours answers them 0 and does not log them). float_answers: (lo, hi): the answers floats in the range or 0.0.
# fixed: {callee: answer} a callee's every answer. show_mem: {callee: [(register, bytes[, offset[, size register]])]} the bytes its pointer arguments point at, logged with the call (with a size register, any register, its value is the count, 1..256 or the run stops: 0x822CFC00's setter 0x828C8A50 takes (6, 0, 0, 7), its r7 being 4, 16 or 64). answer_values: words some answers take. texts: [(argument, [strings])]: a line at the argument's block. arg_or: [(argument, mask)]: bits always set. 'Y': a fake
# function or 0. 'J': a pool as 'P' whose slots' +0x20 are blocks of small floats. 'D': a pool as 'g' whose slot block is never 0. ret: 'r3', 'f1' or None.
# ptrs: the share of seeded block words that are pointers into the blocks (code that follows pointer chains);
# block: the six shared blocks' size (code that indexes records far into them).
def arg_word(g, regs, i):
    """An argument as a call log shows it: registers 3..10 their low halves, 11..18 the upper halves of r3..r10 (a port
    passes them as args[8..16]), 19.. the stack words at r1 + 84 + 8 k (args[16..])."""
    if i <= 10:
        return regs.gpr[i] & 0xFFFFFFFF
    if i <= 18:
        return (regs.gpr[i - 8] >> 32) & 0xFFFFFFFF
    return struct.unpack('>I', g.read((regs.gpr[1] + 84 + 8 * (i - 19)) & 0xFFFFFFFF, 4))[0]


COV_BLOCKS = {}
COV_SEEN = set()
if os.environ.get('RR_BLOCKS'):
    for _l in open(os.environ['RR_BLOCKS']):
        _p = _l.split()
        if _p:
            COV_BLOCKS[int(_p[0], 16)] = [int(x, 16) for x in _p[1:]]
SPECS = {}

# Edge values: the immediates the function compares against (cmpwi / cmplwi), each with its neighbours. Random
# words almost never land on `n == 49` exactly, so an off-by-one port could pass on random inputs alone.
_SIZES, _EDGES = None, {}
def edge_values(image, fn):
    global _SIZES
    if fn in _EDGES: return _EDGES[fn]
    if _SIZES is None:
        _SIZES = {}
        idx = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', 'rust', 'docs', 'function-index', 'functions.csv')
        try:
            for line in open(idx, encoding='utf-8'):
                a, n = line.split(',', 2)[:2]
                if n.isdigit(): _SIZES[int(a, 16)] = int(n)
        except OSError:
            pass
    out = set()
    for a in range(fn, fn + _SIZES.get(fn, 0x200), 4):
        o = a - IMAGE_BASE
        if not 0 <= o < len(image) - 3: break
        w = struct.unpack_from('>I', image, o)[0]
        if w >> 26 in (10, 11):                   # cmpli / cmpi
            v = w & 0xFFFF
            if w >> 26 == 11 and v & 0x8000: v -= 0x10000
            out.update(((v - 1) & 0xFFFFFFFF, v & 0xFFFFFFFF, (v + 1) & 0xFFFFFFFF))
    _EDGES[fn] = sorted(out)
    return _EDGES[fn]


_SC_IMAGE = None
def store_conditionals(fn):
    """The function's stwcx. / stdcx. (opcode 31, xo 150 / 214, Rc 1), and the ldarx / mfmsr / mtmsrd ppcrun has
    no SLEIGH for (xo 84 / 83 / 178), from its size in functions.csv."""
    global _SC_IMAGE
    if _SC_IMAGE is None:
        _SC_IMAGE = open(IMAGE, 'rb').read()
    edge_values(_SC_IMAGE, fn)
    out = []
    for a in range(fn, fn + _SIZES.get(fn, 0x200), 4):
        o = a - IMAGE_BASE
        if not 0 <= o < len(_SC_IMAGE) - 3: break
        w = struct.unpack_from('>I', _SC_IMAGE, o)[0]
        if w >> 26 == 31 and (((w >> 1) & 0x3FF in (150, 214) and w & 1) or (w >> 1) & 0x3FF in (84, 83, 178)):
            out.append((a, w))
    return out
# Callees taking 64-bit values in r3 and r4 (the pad readers: a 12-byte input by value). Their calls always compare
# r3, r4 and the upper halves too, shown as registers 11 and 12: a port passes those as args[8] and args[9].
WIDE_ARGS = {0x822B7958, 0x822B7A50, 0x822B7BA0, 0x822B7B28, 0x822B7A08, 0x822B7AE0}


def trim_stale(e, r, callees):
    """The exe's call log cut, call by call, to the arguments ours passed to those callees (marked short by ours)."""
    pat = re.compile(r'([0-9a-f]+)\(([^()]*)\)')
    ours = pat.findall(r.split(' | ')[1]) if r.count(' | ') >= 2 else []
    head, _, rest = e.partition(' | ')
    calls, _, tail = rest.partition(' | ')
    it = iter(ours)
    def cut(m):
        o = next(it, None)
        if o and o[0] == m.group(1) and int(m.group(1), 16) in callees and o[1].endswith('?'):
            n = o[1].count(',') + 1
            return f"{m.group(1)}({','.join(m.group(2).split(',')[:n])}?)"
        return m.group(0)
    return head + ' | ' + pat.sub(cut, calls) + ' | ' + tail


def spec(addr, **kw):
    if os.environ.get('RR_STRICT') or PPC:
        # RR_STRICT (and ppcrun, which computes as the console does): the spec's allowances dropped (ulp, tol, exe_math), to see whether it matches exactly.
        for k in ('ulp', 'tol', 'exe_math'):
            kw.pop(k, None)
    kw.setdefault('args', '')
    kw.setdefault('floats', 0)
    kw.setdefault('calls', {})
    for a in WIDE_ARGS & set(kw['calls']):
        kw['calls'][a] = ((3, 4, 11, 12),) + tuple(kw['calls'][a][1:])
    kw.setdefault('vt', (1, 0))
    kw.setdefault('globals', [])
    kw.setdefault('ret', None)
    SPECS[addr] = kw


exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_vh4.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_vh3.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_big1.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_big2.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_big3.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmc.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_printf.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_we.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_sm.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_sn.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_downwash.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_drivetopoint.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_driveroute.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_cardrive.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_cardrivetimed.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_cardrivebasic.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_carfleekill.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_rk.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_rkb.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_rrecomp.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_rrecomp3_m.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_r828c.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_r824.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_sky.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_quickwins.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_effect.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_videomode.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_rrecomp3_r.py')).read())
# FR-device-4a/4b/4c/4f: the D3D device's render states, samplers, targets and RAGE's grcState (4c uses 4a's DEVICE).
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_fr4a.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_fr4b.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_fr4c.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_d3dclear.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_fr4f.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_frwc.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_frwh.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_frwg.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_frwp.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_frwm.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_frwq.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_euph1.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_euph2.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_euph3.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_euph4.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_euph5.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_euph6.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_euph7.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_euph8.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_melev.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_sh.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmosp.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmd10.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmd11.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmd12.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmd13.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmd14.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmd15.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmd16.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmd17.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmd18.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_nmd19.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_netchat.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_gamma.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_osa.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_fr4g.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_fr4g3a.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_fr4g2b2.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_texturereaders.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_tiny.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_tiny2.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_tiny3.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_tiny4.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_grcvp.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_r821land.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_untested.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_glass.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_failinghi.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_failinghi2.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_ptxdomain.py')).read())
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_aud9.py')).read())


_PACK_F, _UNPACK_I = struct.Struct('>f').pack, struct.Struct('>I').unpack


def f32bits(x):
    return struct.unpack('>I', struct.pack('>f', x))[0]


def bitsf32(w):
    return struct.unpack('>f', struct.pack('>I', w))[0]


class FloatWords(set):
    """The word addresses that hold floats, and (`ulp`) those written from a normalisation (ulp_mem / ulp_out)."""
    def __init__(self, *a):
        super().__init__(*a)
        self.ulp = set()
        # tol_mem / tol_out: {word: absolute tolerance} (the reviewer's R2 plane words).
        self.tol = {}
        self.args = []
        # tol_out / tol_mem: {word: tolerance} (a float, or 'coord': the case's coordinate scale, see tol_near), and
        # that scale: the largest finite input coordinate the case saw (tol_scale_in, tol_scale_calls).
        self.tol = {}
        self.scale = 0.0
        self.tol_floor = 1e-5


_ONES = b'\1' * 4096


class SeededBytes:
    """A case's seeded bytes (Case.mem) in 4 KB pages, each a byte array and a seeded mask, read as a dict of
    address -> byte (`in`, `[x]`, `get`). Kept for every case of a chunk, where a dict costs ~130 bytes a seeded
    byte (0x821FED08's 0x20000-byte blocks: ~110 MB a case, 10 GB a run)."""
    __slots__ = ('pages',)

    def __init__(self):
        self.pages = {}

    def put(self, a, data):
        """The bytes at a (the address wrapping at 4 GB), over any put there before."""
        pages, n, i = self.pages, len(data), 0
        while i < n:
            a &= 0xFFFFFFFF
            o = a & 4095
            k = min(n - i, 4096 - o)
            e = pages.get(a >> 12)
            if e is None:
                e = pages[a >> 12] = (bytearray(4096), bytearray(4096))
            e[0][o:o + k] = data[i:i + k]
            e[1][o:o + k] = _ONES[:k]
            a, i = a + k, i + k

    def clear(self):
        self.pages = {}

    def __contains__(self, x):
        e = self.pages.get(x >> 12)
        return e is not None and e[1][x & 4095] == 1

    def __getitem__(self, x):
        if x not in self:
            raise KeyError(x)
        return self.pages[x >> 12][0][x & 4095]

    def get(self, x, default=None):
        e = self.pages.get(x >> 12)
        return e[0][x & 4095] if e is not None and e[1][x & 4095] else default


class Case:
    def __init__(self, rng, g, sp):
        self.rng, self.g, self.sp = rng, g, sp
        self.ptrs = 0
        self.block = 0
        self.mem = SeededBytes()  # address -> byte seeded
        self.floats = FloatWords()  # the word addresses that hold floats (seeded as floats, or a spec's float_mem / float_out)
        self.spans = []         # (address, length) seeded
        self.lines = ['c']
        self.blocks = []
        self.edges = []         # edge_values of the function: a share of words and small numbers are these

    def word(self):
        return self.words(1)[0]

    def words(self, n):
        """n seeded words, the random draws those of n calls of word (one loop: the hot path of the seeding)."""
        rng = self.rng
        # random.py's own steps, without its call layers: choice(seq) is seq[_randbelow(len(seq))], randrange(n)
        # _randbelow(n), uniform(a, b) a + (b - a) * random(), and _randbelow(n) (with getrandbits) draws
        # getrandbits(n.bit_length()) until under n (Python 3.12 / 3.14; RR_DUMP_SEEDED showed the cases unchanged).
        # A list chosen from is never empty here (_randbelow(0) would not return).
        assert rng._randbelow == rng._randbelow_with_getrandbits, 'words() inlines _randbelow_with_getrandbits'
        random, bits = rng.random, rng.getrandbits
        edges, ptrs, blocks = self.edges, self.ptrs, self.blocks
        ne, nb, nf = len(edges or ()), len(blocks or ()), len(FAKE_FNS)
        ke, kb, kf = ne.bit_length(), nb.bit_length(), nf.bit_length()
        offs = (0, 0, 0x10, 0x20, 0x40, 0x100)
        pf, uw = _PACK_F, _UNPACK_I
        out = []
        add = out.append
        for _ in range(n):
            r = random()
            if edges and random() < 0.15:
                i = bits(ke)
                while i >= ne: i = bits(ke)
                add(edges[i])
            elif ptrs and blocks and random() < ptrs:
                # ptrs (spec): this share of the seeded words are pointers into the blocks, for code that follows
                # pointer chains (most cases would fault on a 0 or a number otherwise).
                i = bits(kb)
                while i >= nb: i = bits(kb)
                j = bits(3)
                while j >= 6: j = bits(3)
                add(blocks[i] + offs[j])
            elif r < 0.25:
                add(0)
            elif r < 0.35:
                a = bits(5)
                while a >= 16: a = bits(5)
                b = bits(9)
                while b >= 256: b = bits(9)
                i = bits(4)
                while i >= 8: i = bits(4)
                add((1, 2, 3, 4, 0xFFFFFFFF, 0x80000000, a, b)[i])
            elif r < 0.55:
                fs = (0.0, 1.0, -1.0, 0.5, 2.0, -1 + (1 - -1) * random(), -1000 + (1000 - -1000) * random(), 0 + (10 - 0) * random())
                i = bits(4)
                while i >= 8: i = bits(4)
                add(uw(pf(fs[i]))[0])
            elif r < 0.75 and blocks:
                i = bits(kb)
                while i >= nb: i = bits(kb)
                j = bits(3)
                while j >= 6: j = bits(3)
                add(blocks[i] + offs[j])
            elif r < 0.8:
                i = bits(kf)
                while i >= nf: i = bits(kf)
                add(FAKE_FNS[i])
            else:
                w = bits(32)
                # No signalling NaNs: the recompiler's lfs / stfs go through the host's floats, which quiet them (the CPU
                # copies them as they are), so a copy through f0 would differ from ours for that reason alone.
                if w & 0x7F800000 == 0x7F800000 and w & 0x7FFFFF and not w & 0x400000:
                    w |= 0x400000
                add(w)
        return out

    def word_bytes(self, n):
        """n seeded words (as `words`), big-endian."""
        return struct.pack('>%dI' % n, *self.words(n))

    def put(self, a, data):
        # A field of a null pointer: nothing to plant there; the exe faults on it and the case is dropped.
        if (a & 0xFFFFFFFF) < 0x10000:
            return
        self.mem.put(a, data)
        self.g.write(a, data)
        self.lines.append(f'm {a:x} {data.hex()}')
        self.spans.append((a, len(data)))

    def unseed(self, image):
        """Put back what the seeding changed (the image's bytes, or zeros), for the next case."""
        for a, n in self.spans:
            off = a - IMAGE_BASE
            data = image[off:off + n] if 0 <= off < len(image) else bytes(n)
            try:
                self.g.write(a, data.ljust(n, b'\0'))
            except GuestError:
                pass

    def seed(self):
        g = self.g
        # tu8g_reset gives the heap back but leaves its bytes: clear what the cases use.
        g.write(0x40000000, bytes(0x4000))
        # block (spec): the six shared blocks' size, for code that indexes records far into them.
        bs = self.block or BLOCK
        self.blocks = [g.alloc(bs) for _ in range(BLOCKS)]
        # A vtable: every word a fake function. Most blocks start with a pointer to it.
        vt = self.vt = g.alloc(BLOCK)
        self.put(vt, struct.pack('>%dI' % (BLOCK // 4), *[self.rng.choice(FAKE_FNS) for _ in range(BLOCK // 4)]))
        for b in self.blocks:
            self.put(b, self.word_bytes(bs // 4))
            if self.rng.random() < 0.6:
                self.put(b, struct.pack('>I', vt))
        # The end of a chain: random words, but its first word (a next link) 0.
        self.end = g.alloc(BLOCK)
        self.put(self.end, struct.pack('>I', 0) + self.word_bytes(BLOCK // 4 - 1))
        # A list: every word a pointer to a block.
        self.list = g.alloc(BLOCK)
        self.put(self.list, struct.pack('>%dI' % (BLOCK // 4), *[self.rng.choice(self.blocks) for _ in range(BLOCK // 4)]))

    def arg(self, k):
        rng = self.rng
        return {'p': lambda: rng.choice(self.blocks), 'w': self.word, 'b': lambda: rng.randrange(2),
                'Z': lambda: 0 if rng.random() < 0.5 else self.word() or 1,
                'q': lambda: 0 if rng.random() < 0.5 else rng.choice(self.blocks), 'V': self.small_floats, 'n': lambda: rng.choice(self.edges) if self.edges and rng.random() < 0.3 else rng.randrange(8), 'v': lambda: self.vt, 'l': lambda: self.list, 'e': lambda: self.end, 'o': lambda: 4 * rng.randrange(16), 's': lambda: rng.randrange(-4, 8) & 0xFFFFFFFF, 'Y': lambda: rng.randrange(8, 44), 'J': lambda: rng.choice((726, 364, 329, 734, 1302, 1900, 0, 735, 707, 711, 942, 738, 2107, 2111)), 'z': lambda: 0, 'G': self.big, 'W': lambda: self.big(0x8000), 'B': lambda: self.big(0x1000), 'O': self.obj, 'D': self.date_text, 'E': self.obj_pool}[k]()

    def date_text(self):
        """A block holding a save date "dd/mm/yy hh:mm:ss", now and then with one byte changed or cut short: kind 'D'."""
        rng = self.rng
        s = bytearray(b'%02d/%02d/%02d %02d:%02d:%02d' % tuple(rng.randrange(100) for _ in range(6)))
        r = rng.random()
        if r < 0.3:
            s[rng.randrange(len(s))] = rng.choice(b'09/: Ax')
        elif r < 0.4:
            s = s[:rng.randrange(len(s) + 1)]
        elif r < 0.45:
            s += b'1'
        b = rng.choice(self.blocks)
        self.put(b, bytes(s) + b'\0')
        return b

    def obj(self):
        """An object: a block whose +0 is the vtable block (kind 'O')."""
        b = self.rng.choice(self.blocks)
        self.put(b, struct.pack('>I', self.vt))
        return b

    def obj_pool(self):
        """A pool of objects (kind 'E'): slots at a fresh block (+0, 0x40 bytes each, +0xC), each slot's +0 the vtable
        block, flag bytes (+4) about a quarter free (0x80), a count of 0..8 (+8), as a pool of objects with deleting
        destructors is."""
        rng = self.rng
        pool, flags, slots = self.g.alloc(BLOCK), self.g.alloc(BLOCK), self.g.alloc(8 * 0x40)
        self.put(flags, bytes(0x80 if rng.random() < 0.25 else 0 for _ in range(BLOCK)))
        self.put(slots, self.word_bytes(8 * 0x40 // 4))
        for k in range(8):
            self.put(slots + 0x40 * k, struct.pack('>I', self.vt))
        count = rng.choice((0, 1, 2, 8, 8, 8))
        self.put(pool, struct.pack('>6I', slots, flags, count, 0x40, 0, count) + bytes(BLOCK - 24))
        return pool

    def big(self, n=0x4000):
        """A fresh 16 KB block of random words (an object past 4 KB): kind 'G'."""
        blk = self.g.alloc(n)
        self.put(blk, self.word_bytes(n // 4))
        return blk

    def small_floats(self):
        """A fresh block of small floats (-2..2), its words +0x80.. in 0.5..2: an argument kind 'V'."""
        blk = self.g.alloc(BLOCK)
        vals = [self.rng.uniform(-2, 2) for _ in range(32)] + [self.rng.uniform(0.5, 2) for _ in range(BLOCK // 4 - 32)]
        self.put(blk, struct.pack('>%df' % len(vals), *vals))
        return blk

    def glob(self, addr, n, kind):
        rng = self.rng
        if kind in ('f', 'F', 'j'):
            self.floats.update(range(addr & ~3, addr + max(n, 4), 4))
        if isinstance(kind, int):
            # An integer kind is that word.
            data = struct.pack('>I', kind & 0xFFFFFFFF)
        elif kind == 'w':
            data = self.word_bytes(n // 4)
        elif kind == 'r':
            # A lane mask: each word 0 or all ones (a start-up vector constant such as 0x831AB6F0).
            data = b''.join(struct.pack('>I', rng.choice((0, 0xFFFFFFFF))) for _ in range(n // 4))
        elif kind == 'n':
            # A small word, 0..7 (a mode or index the code looks up in a table).
            data = struct.pack('>I', rng.randrange(8))
        elif kind == 'p':
            data = struct.pack('>I', rng.choice(self.blocks))
        elif kind == 'v':
            data = struct.pack('>I', self.vt)
        elif kind == 'l':
            data = struct.pack('>I', self.list)
        elif kind == 'e':
            data = struct.pack('>I', self.end)
        elif kind == 'X':
            # A table of n bytes of fake functions (a dispatch table).
            data = b''.join(struct.pack('>I', rng.choice(FAKE_FNS)) for _ in range(max(n, 4) // 4))
        elif kind == 'G':
            data = struct.pack('>I', self.big())
        elif kind == 'U':
            # A climb type (+0x74 / +0xC of the climb tasks): 103..122.
            data = struct.pack('>I', rng.randrange(103, 123))
        elif kind == 'Q':
            # An entity's class word (+0x28): the class bits 22..25 of a building, car, ped or object, the rest random.
            data = struct.pack('>I', (self.word() & ~0x03C00000) | rng.choice((0x00400000, 0x00800000, 0x00C00000, 0x01000000, 0x01800000)))
        elif kind == 'M':
            # A frontend menu: a fresh 16 KB block whose item count (+0xBCC) and cursor (+0xC7C) are 0..19.
            m = self.big()
            self.put(m + 3020, struct.pack('>I', rng.randrange(20)))
            self.put(m + 3196, struct.pack('>I', rng.randrange(20)))
            data = struct.pack('>I', m)
        elif kind == 'A':
            # The audio bank sets (the word 0x831C8B20) placed so that set 0's sound pool word (+0x38B0) falls in a block.
            data = struct.pack('>I', (rng.choice(self.blocks) - 0x38B0) & 0xFFFFFFFF)
        elif kind == 'C':
            # A pointer to a block whose 16-bit +4 (a count) is 1..3.
            b = rng.choice(self.blocks)
            self.put(b + 4, struct.pack('>H', rng.randrange(1, 4)))
            data = struct.pack('>I', b)
        elif kind == 'TA':
            # As 'T' (a two-letter kind), and its per-thread object (+0x68C, the current allocator) is a block whose vtable is the vtable block.
            tls, allocator = rng.choice(self.blocks), rng.choice(self.blocks)
            self.put(tls + 0xC, struct.pack('>I', allocator))
            self.put(allocator, struct.pack('>I', self.vt))
            data = struct.pack('>I', (tls - 0x680) & 0xFFFFFFFF)
        elif kind == 'T':
            # A thread's TLS block placed so that its +0x68C (the per-thread object) and +0x6AC words fall in a block.
            data = struct.pack('>I', (rng.choice(self.blocks) - 0x680) & 0xFFFFFFFF)
        elif kind == 'f':
            data = b''.join(struct.pack('>f', rng.choice((0.0, 1.0, -1.0, 0.5, rng.uniform(-1, 1), rng.uniform(-100, 100))))
                            for _ in range(max(n, 4) // 4))
        elif kind == 'F':
            data = b''.join(struct.pack('>f', rng.uniform(0.5, 2)) for _ in range(max(n, 4) // 4))
        elif kind == 'j':
            # Floats of very few bits (n / 4, |n| under 8), for code that multiplies several times over.
            data = b''.join(struct.pack('>f', rng.randrange(-7, 8) / 4) for _ in range(max(n, 4) // 4))
        elif kind == 'h':
            # Floats of few bits (n / 16, |n| under 256): sums and products land exactly, so a fused and a plain
            # multiply-add agree and the check needs no allowance for the recompiled exe's arithmetic.
            data = b''.join(struct.pack('>f', rng.randrange(-255, 256) / 16) for _ in range(max(n, 4) // 4))
        elif kind == '4':
            # Words 0..3.
            data = b''.join(struct.pack('>I', rng.randrange(4)) for _ in range(max(n, 4) // 4))
        elif kind == 'm':
            # A lane mask: half of them all zero, else each word 0 or 0xFFFFFFFF.
            z = rng.random() < 0.5
            data = b''.join(struct.pack('>I', 0 if z else rng.choice((0, 0xFFFFFFFF))) for _ in range(max(n, 4) // 4))
        elif kind == 'S':
            # A pointer to a section table (carcols.dat style): 4 KB, +0 a block of 136-byte sections, a 16-bit count
            # 1..3 at +4, and the -1 link at +0x5F0 + 0x84 that ends the walk.
            big = self.g.alloc(0x1000)
            self.put(big, self.word_bytes(0x1000 // 4))
            self.put(big, struct.pack('>I', rng.choice(self.blocks)))
            self.put(big + 4, struct.pack('>H', rng.randrange(1, 4)))
            self.put(big + 1520 + 132, struct.pack('>I', 0xFFFFFFFF))
            data = struct.pack('>I', big)
        elif kind == 'H':
            data = struct.pack('>H', rng.randrange(1, 4))
        elif kind == 'Z':
            data = struct.pack('>I', 0 if rng.random() < 0.5 else self.word() or 1)
        elif kind == 'b':
            data = bytes([rng.randrange(2)])
        elif kind == 'y':
            data = struct.pack('>I', 0 if rng.random() < 0.03 else rng.choice(self.blocks))
        elif kind == 'q':
            data = struct.pack('>I', 0 if rng.random() < 0.5 else rng.choice(self.blocks))
        elif kind == 'V':
            data = struct.pack('>I', self.small_floats())
        elif kind == 'k':
            # A pointer to a fresh 4 KB block of halfwords 0..7 (a table of small indices, polygons' vertices say).
            blk = self.g.alloc(0x1000)
            self.put(blk, struct.pack('>%dH' % (0x1000 // 2), *[rng.randrange(8) for _ in range(0x1000 // 2)]))
            data = struct.pack('>I', blk)
        elif kind == 'B':
            # A pointer to a fresh 4 KB block of random words (an object bigger than a block).
            big = self.g.alloc(0x1000)
            self.put(big, self.word_bytes(0x1000 // 4))
            data = struct.pack('>I', big)
        elif kind == 'P':
            # A pointer to a small pool: slots at a block (+0, 0x40 bytes each, +0xC), zeroed flag bytes (+4), count 8
            # (+8), first free 0 (+0x10), used 8 (+0x14); a handle of 0 names its first slot.
            pool = self.g.alloc(BLOCK)
            flags = self.g.alloc(BLOCK)
            self.put(flags, bytes(BLOCK))
            self.put(pool, struct.pack('>6I', rng.choice(self.blocks), flags, 8, 0x40, 0, 8) + bytes(BLOCK - 24))
            data = struct.pack('>I', pool)
        elif kind == 'R':
            # The 82289688 handle table: 256 entries of 0x2C bytes (+0 a type 1 or 2, +4 a handle: slot << 8 | its flag byte) over
            # two pools (the words at 0x82FB0700 and 0x831D5388, slots 0xA00 apart, 64 of them), the handles mostly matching
            # their pool's flag bytes (the flag bytes 0, 1, 2 or 0x80), so that the slot is found and its fields are read.
            pools = []
            for pa in (0x82FB0700, 0x831D5388):
                slots, flags, pool = self.g.alloc(64 * 0xA00), self.g.alloc(64), self.g.alloc(0x40)
                self.put(slots, self.word_bytes(64 * 0xA00 // 4))
                fl = bytes(rng.choice((0, 0, 1, 2, 0x80)) for _ in range(64))
                self.put(flags, fl)
                for i in range(64):
                    self.put(slots + i * 0xA00, struct.pack('>I', self.vt))
                    self.put(slots + i * 0xA00 + 0x9C4, struct.pack('>I', rng.choice((0, 1, 2, 3))))
                    self.put(slots + i * 0xA00 + 0x28, struct.pack('>I', rng.choice((0, 0x00060000, 0x00020000, self.word()))))
                self.put(pool, struct.pack('>IIII', slots if rng.random() < 0.9 else 0, flags, 64, 0xA00))
                self.put(pa, struct.pack('>I', pool))
                pools.append(fl)
            tbl = self.g.alloc(4 + 256 * 0x2C)
            ent = bytearray(4 + 256 * 0x2C)
            for i in range(256):
                t = rng.choice((0, 1, 1, 2, 2, 3))
                idx = rng.randrange(64)
                h = (idx << 8) | (pools[t & 1 ^ 1][idx] if t in (1, 2) and rng.random() < 0.8 else rng.randrange(256))
                ent[4 + i * 0x2C] = t
                ent[8 + i * 0x2C:12 + i * 0x2C] = struct.pack('>I', h)
            self.put(tbl, bytes(ent))
            data = struct.pack('>I', tbl)
        elif kind == 'g':
            # A pool as 'P' with a count of 0..8, about a quarter of the flag bytes marked free (0x80), and now and then
            # a slot block of 0 (so slot 0 is the null handle).
            pool = self.g.alloc(BLOCK)
            flags = self.g.alloc(BLOCK)
            self.put(flags, bytes(0x80 if rng.random() < 0.25 else 0 for _ in range(BLOCK)))
            count = rng.choice((0, 1, 2, 8, 8, 8))
            base = 0 if rng.random() < 0.1 else rng.choice(self.blocks)
            self.put(pool, struct.pack('>6I', base, flags, count, 0x40, 0, count) + bytes(BLOCK - 24))
            data = struct.pack('>I', pool)
        elif kind == 'D':
            # A pool as 'g' (a count of 0..8, about a quarter of the flag bytes marked free) whose slot block is never 0,
            # as every pool the game makes has one.
            pool = self.g.alloc(BLOCK)
            flags = self.g.alloc(BLOCK)
            self.put(flags, bytes(0x80 if rng.random() < 0.25 else 0 for _ in range(BLOCK)))
            count = rng.choice((0, 1, 2, 8, 8, 8))
            self.put(pool, struct.pack('>6I', rng.choice(self.blocks), flags, count, 0x40, 0, count) + bytes(BLOCK - 24))
            data = struct.pack('>I', pool)
        elif kind == 'J':
            # A pool as 'P' whose slots' +0x20 (an entity's matrix) are blocks of small floats, a few slots marked free.
            pool, flags, slots = self.g.alloc(BLOCK), self.g.alloc(BLOCK), self.g.alloc(BLOCK)
            self.put(flags, bytes(0x80 if rng.random() < 0.25 else 0 for _ in range(BLOCK)))
            self.put(slots, bytes(BLOCK))
            for k in range(8):
                self.put(slots + 0x40 * k + 0x20, struct.pack('>I', self.small_floats()))
            self.put(pool, struct.pack('>6I', slots, flags, 8, 0x40, 0, 8) + bytes(BLOCK - 24))
            data = struct.pack('>I', pool)
        elif kind == 'Y':
            # A fake function's address (an indirect callee to hook) or 0.
            data = struct.pack('>I', rng.choice(FAKE_FNS + (0,)))
        elif kind == '@':
            # Always a fake function's address (a callback the code calls without a null check).
            data = struct.pack('>I', rng.choice(FAKE_FNS))
        elif kind == 'K':
            data = b''.join(struct.pack('>H', rng.randrange(4) << 14 | rng.randrange(8)) for _ in range(max(n, 2) // 2))
        elif kind == 'u':
            # A word whose low half is a count 0..7 and whose high half is random (a u16 count at +2 beside other data).
            data = b''.join(struct.pack('>HH', rng.randrange(0x10000), rng.randrange(8)) for _ in range(max(n, 4) // 4))
        elif kind == 'n':
            data = b''.join(struct.pack('>I', rng.randrange(8)) for _ in range(max(n, 4) // 4))
        elif kind == 'L':
            # A list of 8-byte entries whose first words are objects (blocks whose +0 is the vtable block).
            b = rng.choice(self.blocks)
            for k in range(16):
                ob = rng.choice(self.blocks)
                self.put(ob, struct.pack('>I', self.vt))
                self.put(b + 8 * k, struct.pack('>I', ob))
            data = struct.pack('>I', b)
        elif kind == 'TX':
            # A fresh texture object ('OF'): its type byte (+8) and use count (+10) often 2 and 1, the last use of one
            # the game made, so that letting it go deletes it.
            b = self.big(BLOCK)
            self.put(b, struct.pack('>I', self.vt))
            self.put(b + 8, struct.pack('>I', rng.choice((0x02000001, 0x02000001, 0x02000002, 0x01000001, self.word()))))
            data = struct.pack('>I', b)
        elif kind == 'LF':
            # A fresh block of eight fresh objects ('OF'): a list of things an object owns and deletes (counts 0..7).
            objs = []
            for _ in range(8):
                o_ = self.big(BLOCK)
                self.put(o_, struct.pack('>I', self.vt))
                objs.append(o_)
            lst = self.big(32)
            self.put(lst, b''.join(struct.pack('>I', o_) for o_ in objs))
            data = struct.pack('>I', lst)
        elif kind == 'OF':
            # As 'O', in a fresh block: an object no seeded pointer can alias (one an object owns, which deleting
            # must not reach the owner).
            b = self.big(BLOCK)
            self.put(b, struct.pack('>I', self.vt))
            data = struct.pack('>I', b)
        elif kind == 'OFq':
            # As 'OF', or (half of the cases) 0: an owned child that may be missing, which no other seeded pointer aliases.
            b = self.big(BLOCK)
            self.put(b, struct.pack('>I', self.vt))
            data = struct.pack('>I', 0 if rng.random() < 0.5 else b)
        elif kind == 'Oq':
            # As 'O', or (half of the cases) 0: a singleton that may not exist.
            b = rng.choice(self.blocks)
            self.put(b, struct.pack('>I', self.vt))
            data = struct.pack('>I', 0 if rng.random() < 0.5 else b)
        elif kind == 'O':
            # A pointer to an object block whose +0 is the vtable block.
            b = rng.choice(self.blocks)
            self.put(b, struct.pack('>I', self.vt))
            data = struct.pack('>I', b)
        elif kind == 'o':
            data = b''.join(struct.pack('>I', 4 * rng.randrange(16)) for _ in range(max(n, 4) // 4))
        elif kind == 'N':
            data = struct.pack('>I', rng.choice((0, 1, 2, 126, 127, 128, 129, 0xFFFFFFFF, rng.randrange(130))))
        else:
            data = bytes(n)
        self.put(addr, data)


STALLED_EXIT = 75   # renderready_cases.rs: a case of ours ran over RR_CASE_SECS


def run_cases(runner, root, lines, name='', number=lambda i: i, hung=None):
    """The cases (each from its `c` line) through ours. A case ours is still running after RR_CASE_SECS (the runner's
    watchdog exit, as the guest's deadline stops the exe) is reported as `HANG <name> case <number(i)>` (i: its place
    among these cases), its index put in `hung`; it gets the line `HUNG`, which matches nothing, and the cases after it
    run in a fresh runner."""
    starts = [i for i, l in enumerate(lines) if l == 'c']
    cases = [lines[a:b] for a, b in zip(starts, starts[1:] + [len(lines)])]
    head, got = (lines[:starts[0]] if starts else lines), []
    env = {**os.environ, 'RR_CASE_SECS': str(CASE_SECS)}
    while True:
        out = subprocess.run(runner, cwd=root, input='\n'.join(head + [l for c in cases for l in c]) + '\n',
                             capture_output=True, text=True, env=env)
        done = out.stdout.splitlines()
        got += done
        if out.returncode != STALLED_EXIT or len(done) >= len(cases):
            return out, got
        print(f'HANG {name} case {number(len(got))}: ours still ran after RR_CASE_SECS ({CASE_SECS} s)', flush=True)
        if hung is not None:
            hung.append(len(got))
        got.append('HUNG: ours ran over the case time limit')
        cases = cases[len(done) + 1:]
        if not cases:
            return subprocess.CompletedProcess(runner, 0, '', ''), got


# est_sites (the estimate audit, magpie 2026-11-23; checks/estkey.py): [(estimate address, end-of-Newton address,
# kind)] where the exe takes the console's square-root estimate (vrsqrtefp 'v', frsqrte 's' / 'd') and ours plain
# 1 / sqrt. Each case runs twice on the exe: as it is, and with each site's refined result plain (the same case's
# memory). Ours matches the console's answer, or, word by word, where the two runs differ, the plain run's word or a
# float within |c - p| + 1 ulp of the console's (estkey.text_match); a decision the two runs take differently (the
# shape of the log moved) must be the plain run's exactly, with the plain run drawing no memory the console's did not,
# and is logged per case (est_decisions: [compare addresses] give its distance and traced bound). Every word where
# the two runs agree must be the console's.
EST = [None, None]   # the exe side's mode for est_sites ('c' / 'p') and the list its named decisions are logged in
DROPS = {}   # dropped cases by why (GuestError, and on ppcrun Unsupported / Stalled)
# RR_SNAPS: a glob of oracle memory snapshots for the specs' `snap` knob (see snapseed.py); SNAP_CASES counts the cases
# drawn from each.
import glob as _glob
SNAPS = sorted(_glob.glob(os.environ['RR_SNAPS'])) if os.environ.get('RR_SNAPS') else []
SNAP_CASES = {}


STACK_READS, STACK_FRAME = {}, {}
if not os.environ.get('RR_NO_STACK'):
    for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'stack_args.txt')):
        p = l.split()
        if p and p[0] == 'S':
            STACK_READS[int(p[1], 16)] = [int(x, 16) for x in p[2:]]
        elif p and p[0] == 'F':
            STACK_FRAME[int(p[1], 16)] = int(p[2], 16)


# RR_CACHE=<folder>: the exe side of each function (its cases, what it did, what it dropped) kept on disk and used
# again while nothing it depends on changed: the function's spec (its values and the code of any functions in it), the
# tools it runs on (every loaded module under tools/xbox360-re but the spec files), the exe image, Python's version
# and the RR_ settings. Only our side is run again. Off without RR_CACHE; RR_NOCACHE=1 ignores it for one run.
# Not used with the options that read the exe side's live state (RR_PCCOV, RR_COV, RR_CALLCOUNT, RR_REPLAY,
# RR_STATES, RR_STOP_KEPT, RR_SHOW, PPCRUN_COVERAGE, a function's blocks).
# ponytail: a spec function's globals are followed one level down only; a change two calls deep in a spec helper is
# missed. Run with RR_NOCACHE=1 (the weekly full recheck does) if in doubt.
_CACHE_SKIP_ENV = {'RR_RUNNER', 'RR_RUNNER_NM', 'RR_JOBS', 'RR_FN_TIMEOUT', 'RR_FN_MIN', 'RR_BAD', 'RR_WIDTH',
                   'RR_EXACT', 'RR_NANEQ', 'RR_NANSTRICT', 'RR_CACHE', 'RR_NOCACHE', 'RR_DUMP', 'RR_DUMP_SEEDED',
                   'RR_REL_DETAIL', 'RR_WORDS_WHY', 'RR_FAILFAST', 'RR_SEED', 'RR_SEEDS', 'RR_CASES'}
_CACHE_LIVE_ENV = ('RR_PCCOV', 'RR_COV', 'RR_CALLCOUNT', 'RR_REPLAY', 'RR_STATES', 'RR_STOP_KEPT', 'RR_SHOW',
                   'PPCRUN_COVERAGE')

# RR_TOPUP=<m> (off by default): cases dropped (the exe faulted) are made up by drawing more, the random stream going on
# after the standard ones (which stay as they were), until the full count is compared or m x the count is drawn. The
# result line then gives the compared / drawn / dropped counts, and `short` when the cap came first. With
# PPCRUN_COVERAGE, a case's branches are written only once it is compared: a dropped case's (and the thrown-away first
# run's) are forgotten, so coverage.py counts compared cases only.
TOPUP = int(os.environ.get('RR_TOPUP') or 0)

# With RR_TOPUP, a function whose first chunk of cases (RR_CHUNK, 500; a seed's 125 when that is all it draws) all
# fault is stopped there, `short` as before and `stopped` on its line: drawing on to the cap (20,000 cases for seed 1
# and 1,250 per later seed at RR_TOPUP=10) could only end short, a fail (827C4058: 63 s for seed 1, 58 s for the 16
# seeds; now 3 s and 6 s). To pass, a function must keep 1 case in RR_TOPUP; one keeping 1 in 10 faults on all of 125
# draws by a chance of 2e-6, on 500 of 1e-23. Without RR_TOPUP it draws on as before (a few kept cases can pass there).
# RR_FAILFAST=1 (off by default): stop a function at the first chunk with a case that misses, and with RR_SEEDS skip
# its later seeds (they print no line). The verdict is the same fail, sooner; the counts are only the chunks run, so
# leave it off when you want to know how many cases miss.
FAILFAST = bool(os.environ.get('RR_FAILFAST'))


def topup_cov(kept):
    if TOPUP and PPC and os.environ.get('PPCRUN_COVERAGE'):
        import ppcrun
        if not hasattr(ppcrun, '_topup_keep'):
            ppcrun._topup_keep, ppcrun._keep_coverage = ppcrun._keep_coverage, lambda: None
        if kept:
            ppcrun._topup_keep()
        else:
            ppcrun._seen.difference_update(ppcrun._new)
            ppcrun._new.clear()


def _stable(x, depth=0):
    """A value's content as plain data, functions by their code, for hashing."""
    if depth > 6:
        return '...'
    if hasattr(x, '__code__'):
        g = getattr(x, '__globals__', {})
        names = {n: _stable(g[n], depth + 1) for n in x.__code__.co_names if n in g and not isinstance(g[n], type(os))}
        return ('fn', _code(x.__code__), tuple(_stable(c.cell_contents, depth + 1) for c in (x.__closure__ or ())),
                _stable(x.__defaults__, depth + 1), tuple(sorted(names.items(), key=lambda t: t[0])) if depth < 2 else ())
    if isinstance(x, dict):
        return ('d', tuple(sorted(((repr(k), _stable(v, depth + 1)) for k, v in x.items()), key=lambda t: t[0])))
    if isinstance(x, (list, tuple)):
        return (type(x).__name__, tuple(_stable(v, depth + 1) for v in x))
    if isinstance(x, (set, frozenset)):
        return ('s', tuple(sorted(repr(_stable(v, depth + 1)) for v in x)))
    return repr(x)


def _code(c):
    return (c.co_code, c.co_names, tuple(_code(k) if hasattr(k, 'co_code') else repr(k) for k in c.co_consts))


_TOOLS_KEY = None


def cache_path(fn, seed, n, plant_every, image):
    """Where fn's exe side is kept, or None when the cache is off for this run."""
    global _TOOLS_KEY
    if not os.environ.get('RR_CACHE') or os.environ.get('RR_NOCACHE') or fn in COV_BLOCKS:
        return None
    if any(os.environ.get(k) for k in _CACHE_LIVE_ENV):
        return None
    import hashlib
    if _TOOLS_KEY is None:
        here = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
        h = hashlib.sha256(sys.version.encode())
        for name, m in sorted(sys.modules.items()):
            f = getattr(m, '__file__', None) or ''
            if f and os.path.normpath(f).startswith(here) and not os.path.basename(f).startswith('renderready_specs'):
                h.update(name.encode() + open(f, 'rb').read())
            elif name == 'pypcode':
                h.update(repr(getattr(m, '__version__', '')).encode())
        h.update(hashlib.sha256(image).digest())
        h.update(repr(sorted((k, v) for k, v in os.environ.items() if k.startswith('RR_') and k not in _CACHE_SKIP_ENV)).encode())
        h.update(repr((PPC, os.environ.get('TU8GUEST'))).encode())
        _TOOLS_KEY = h.hexdigest()
    try:
        spec_key = repr(_stable(SPECS[fn]))
    except Exception:
        return None
    k = hashlib.sha256(f'{_TOOLS_KEY} {fn:08X} {seed} {n} {plant_every}'.encode() + spec_key.encode()).hexdigest()[:24]
    os.makedirs(os.environ['RR_CACHE'], exist_ok=True)
    return os.path.join(os.environ['RR_CACHE'], f'{fn:08X}_s{seed}_n{n}_{k}.pkl')


def run(g, image, fn, sp_entry, rng):
    s = SPECS[fn]
    # enter: where the exe side is entered when the spec's key has no entry of its own (a jump table: its parent); ours runs the key's arm.
    # at: the function the spec runs, when its key is another (a second spec of one function: a chain with inline).
    fn = s.get('at', fn)
    c = Case(rng, g, sp_entry)
    c.ptrs, c.block = s.get('ptrs', 0), s.get('block', 0)
    c.edges = edge_values(image, fn)
    c.seed()
    for off in s.get('zero_at', ()):
        # A word cleared in every seeded block (a list's link, so that lists through the blocks end).
        for b in c.blocks + [c.vt, c.list, c.end]:
            c.put(b + off, bytes(4))
    for a, n, kind in s['globals']:
        c.glob(a, n, kind)
    for a, vals in s.get('global_values', ()):
        # global_values: [(address, [values])]: a word most cases give one of the values (a kind a table walk tests).
        if rng.random() < 0.85:
            c.put(a, struct.pack('>I', rng.choice(vals) & 0xFFFFFFFF))
    for a, vals in s.get('global_always', ()):
        # global_always: [(address, [values])]: every case gives that word one of the values (a layout the code indexes
        # stack buffers by, which a random one would overrun).
        c.put(a, struct.pack('>I', rng.choice(vals) & 0xFFFFFFFF))
    args = [c.arg(k) for k in s['args']]
    for i, vals in s.get('arg_values', {}).items():
        # arg_values: {argument: [values]}: most cases give that argument one of the values (a kind a switch tests).
        if rng.random() < 0.8:
            args[i] = rng.choice(vals) & 0xFFFFFFFF
    for i, off in s.get('arg_sub', ()):
        # arg_sub: [(argument, offset)]: the argument placed so that its field at the offset is a block's start (an
        # object whose fields past 128 KB are the ones used).
        args[i] = (rng.choice(c.blocks) - off) & 0xFFFFFFFF
    for i, vals in s.get('arg_always', {}).items():
        # arg_always: {argument: [values]}: every case gives that argument one of the values (a function it calls).
        args[i] = rng.choice(vals) & 0xFFFFFFFF
    for (i, j), pairs in s.get('arg_pairs', {}).items():
        # arg_pairs: {(argument, argument): [(value, value)]}: every case gives the two arguments one of the pairs
        # (a state and a value it takes, which separate lists can't tie together).
        a, b = rng.choice(pairs)
        args[i], args[j] = a & 0xFFFFFFFF, b & 0xFFFFFFFF
    for i, (j, offs) in s.get('arg_near', {}).items():
        # arg_near: {argument: (other argument, [offsets])}: that argument is the other plus an offset (an end pointer).
        args[i] = (args[j] + rng.choice(offs)) & 0xFFFFFFFF
    for off, kind in s.get('stack_args', ()):
        # stack_args: [(offset, kind)]: arguments past r10, seeded in the caller's frame at the entry r1 + offset.
        # An int: that word; a list: one of those words, for this case.
        if isinstance(kind, list):
            kind = rng.choice(kind)
        if isinstance(kind, int):
            c.put(sp_entry + off, struct.pack('>I', kind & 0xFFFFFFFF))
            continue
        c.glob(sp_entry + off, 4, kind)
    for i, off, kind in s.get('fields', ()):
        # A null pointer argument has no fields to seed (the low page is unmapped).
        if rng.random() < 0.9 and (args[i] + off) & 0xFFFFFFFF >= 0x10000:
            c.glob((args[i] + off) & 0xFFFFFFFF, 4, kind)
    for i, mask in s.get('arg_or', ()):
        # arg_or: [(argument, mask)]: bits set in that argument (a mode the check can follow).
        args[i] |= mask
    for i, choices in s.get('texts', ()):
        # texts: [(argument, [byte strings])]: one of them, with its zero, at the argument (a 'B' block).
        if args[i]:  # not at an argument of 0 (a 'q' that came out null)
            c.put(args[i], rng.choice(choices) + b'\0')
    if s.get('vecconsts'):
        # vecconsts: the start-up vector constants the game's static initializers fill in (zero in the image;
        # rust/docs/weapons/vecconsts.md): the xyz mask, (0, 0, 0, 1), the estimate guard and the lane masks.
        for a, words in VECCONSTS.items():
            c.put(a, struct.pack('>4I', *words))
    for i, off, kind in s.get('fields_always', ()):
        # Fields that every case seeds (a loop step that must not be 0 or random, say); a 0 argument has none.
        if args[i]:
            c.glob((args[i] + off) & 0xFFFFFFFF, 4, kind)
    for i, off, vals in s.get('field_values', ()):
        # field_values: [(argument, offset, [values])]: a word most cases give one of the values (a kind a switch tests);
        # every case with field_values_always (a layout the game always keeps, e.g. a table's extremes inside it).
        if (s.get('field_values_always') or rng.random() < 0.85) and (args[i] + off) & 0xFFFFFFFF >= 0x10000:
            c.put((args[i] + off) & 0xFFFFFFFF, struct.pack('>I', rng.choice(vals) & 0xFFFFFFFF))
    def plant(base, node, parent=0, rebase=0):
        # tree / gtree / answer_tree: objects laid out by a dict {offset: what}: what is a dict (a fresh block, sized
        # by its keys or '_n', the pointer put there), a list (one of them, chosen per case), an int (that word), a
        # string (a seed kind), (kind, bytes) or bytes (a text, with its zero). Everything not named is random words.
        # rebase: a resource's pointers as stored before placing: each fresh block's pointer planted less `rebase`
        # (the map's page then moves them by it), with the node's '_or' bits (one of them, if a list) or-ed in.
        for off, what in node.items():
            if not isinstance(off, int):
                continue
            at = (base + off) & 0xFFFFFFFF
            if isinstance(what, list):
                what = rng.choice(what)
            if isinstance(what, dict):
                size = what.get('_n', (max([k for k in what if isinstance(k, int)] + [0]) + 0x100) & ~0xF)
                b = c.big(size)
                bits = what.get('_or', 0)
                bits = rng.choice(bits) if isinstance(bits, list) else bits
                c.put(at, struct.pack('>I', ((b - rebase) & 0xFFFFFFFF) | bits))
                plant(b, what, base, rebase)
            elif isinstance(what, bytes):
                # bytes: a string (its zero added) laid in place.
                c.put(at, what + b'\0')
            elif isinstance(what, int):
                c.put(at, struct.pack('>I', what & 0xFFFFFFFF))
            elif isinstance(what, tuple) and what[0] == 'parent':
                # ('parent',): that word is the address of the block holding the pointer here (a back link).
                c.put(at, struct.pack('>I', parent))
            elif isinstance(what, tuple) and what[0] == 'rel':
                # ('rel', offset, [adds]): the word planted earlier at that offset of this node plus one of the adds
                # (a vector's end after its start).
                w = int.from_bytes(bytes(c.mem.get((base + what[1] + k) & 0xFFFFFFFF, 0) for k in range(4)), 'big')
                c.put(at, struct.pack('>I', (w + rng.choice(what[2])) & 0xFFFFFFFF))
            elif isinstance(what, tuple) and what[0] == 'self':
                # ('self', add): the address of this node's own block plus add (a vtable whose word -4 is planted).
                c.put(at, struct.pack('>I', (base + what[1]) & 0xFFFFFFFF))
            elif isinstance(what, tuple) and what[0] == 'arg':
                # ('arg', i): that word is the case's argument i (an object two arguments share).
                c.put(at, struct.pack('>I', args[what[1]]))
            elif isinstance(what, tuple) and what[0] == 'pick':
                # ('pick', [bytes, ...]): one of these runs laid in place whole, chosen per case (a table the game only ever
                # holds as one of a few sets); its words are floats.
                run_ = rng.choice(what[1])
                c.put(at, run_)
                c.floats.update(range(at & ~3, at + len(run_), 4))
            elif isinstance(what, tuple) and what[0] == 'unit':
                # ('unit', n): n floats of a random direction, normalised (a unit vector, as a light's is).
                while True:
                    v_ = [rng.gauss(0.0, 1.0) for _ in range(what[1])]
                    m_ = math.sqrt(sum(x * x for x in v_))
                    if m_ > 1e-6:
                        break
                c.put(at, b''.join(struct.pack('>f', x / m_) for x in v_))
                c.floats.update(range(at & ~3, at + 4 * what[1], 4))
            elif isinstance(what, tuple):
                c.glob(at, what[1], what[0])
            else:
                c.glob(at, 4, what)
    for i, node in s.get('tree', {}).items():
        # tree: {argument: node}: the argument's own block laid out (not for an argument of 0). A list: one of its
        # items chosen per case, an int that argument's value (0 for none), a dict its block as above.
        if isinstance(node, list):
            node = rng.choice(node)
            if isinstance(node, int):
                args[i] = node & 0xFFFFFFFF
                continue
        if args[i]:
            plant(args[i], node, rebase=s.get('rebase', {}).get(i, 0))
    for a, node in s.get('gtree', {}).items():
        # gtree: {address: node}: laid out at a global. A list: one of its items per case, an int that word there.
        if isinstance(node, list):
            node = rng.choice(node)
            if isinstance(node, int):
                c.put(a, struct.pack('>I', node & 0xFFFFFFFF))
                continue
        plant(a, node)
    if s.get('snap') and SNAPS and rng.random() < s['snap'].get('share', 0.1):
        # snap: {'vt': vtable, 'arg': argument, 'globals': [addresses], 'inline': [callees], 'share': fraction}: with
        # RR_SNAPS set (a glob of oracle memory snapshots: the 360 exe's own heap), that share of the cases takes a real
        # object of the vtable from one of them: the argument is the object at its snapshot address, the globals hold
        # the snapshot's words, and every heap page the exe touches that the case did not seed comes from the snapshot
        # (snapseed.page, on first touch; ours gets the same pages). 'inline': callees these cases run for real (the
        # walks over the real level), as the spec-wide inline. Inert without RR_SNAPS (the draws are unchanged).
        import snapseed
        sp_ = s['snap']
        path_ = rng.choice(SNAPS)
        found_ = snapseed.objects(path_, sp_['vt'], tuple(sp_.get('globals', ())))
        if found_:
            o_, gl_ = rng.choice(found_)
            for a_, w_ in gl_:
                c.put(a_, w_)
            args[sp_.get('arg', 0)] = o_
            c.snap_inline = list(sp_.get('inline', ()))
            g.fill, g.filled = (lambda n, p_=path_: snapseed.page(p_, n)), []
            SNAP_CASES[os.path.basename(path_)] = SNAP_CASES.get(os.path.basename(path_), 0) + 1
    if s.get('build'):
        # build: fn(rng, case, args): a structure random trees can't make (a linked table) laid out by hand with the
        # case's put / big; it may set the arguments too.
        s['build'](rng, c, args)
    fixed = dict(s.get('fixed', {}))
    # A build's own fixed answers for this case (c.fixed_answers {callee: word}: an object the build laid out, which
    # the callee hands back every time, a geometry or an editor).
    fixed.update(getattr(c, 'fixed_answers', {}))
    # answer_each: {callee: node}: each call the next of eight fresh objects laid out as the node (an allocator called
    # more than once in a case, whose blocks must not overlap), before any other answer; '_k' in the node: that many.
    # A list of words instead: each of twelve calls one of them (a test that clears on some calls and not others);
    # ('arg', i) in the list is that argument (as the build left it). ('distinct', [words]): each call a different one of
    # them (a maker handing each call its own handle); ('distinct', fn(rng, case, args)): the words fn gives after the
    # build (handles that follow the memory the build laid).
    each_q = {}
    for a, node in s.get('answer_each', {}).items():
        each_q[a] = []
        if isinstance(node, tuple) and node[0] == 'distinct':
            ws_ = node[1](rng, c, args) if callable(node[1]) else node[1]
            each_q[a] = [w_ & 0xFFFFFFFF for w_ in rng.sample(ws_, min(12, len(ws_)))]
            continue
        if isinstance(node, list):
            picks_ = [rng.choice(node) for _ in range(12)]
            each_q[a] = [(args[w_[1]] if isinstance(w_, tuple) else w_) & 0xFFFFFFFF for w_ in picks_]
            continue
        for _ in range(node.get('_k', 8)):
            b_ = c.big(node.get('_n', 0x100))
            plant(b_, node)
            each_q[a].append(b_)
    each_all = {a: list(q) for a, q in each_q.items()}
    for a, node in s.get('answer_tree', {}).items():
        # answer_tree: {callee: node}: a fresh object laid out, the callee's every answer (per case, as fixed); a list
        # is one chosen per case, an int that answer.
        if isinstance(node, list):
            node = rng.choice(node)
        if isinstance(node, int):
            fixed[a] = node & 0xFFFFFFFF
            continue
        size = node.get('_n', (max([k for k in node if k != '_n'] + [0]) + 0x100) & ~0xF)
        fixed[a] = c.big(size)
        plant(fixed[a], node)
    for a, picks in s.get('answer_arg', {}).items():
        # answer_arg: {callee: [('arg', i) or a word]}: the callee's every answer, one per case: that argument (a
        # player lookup that answers the ped asked about) or that word.
        w_ = rng.choice(picks)
        fixed[a] = args[w_[1]] if isinstance(w_, tuple) else w_ & 0xFFFFFFFF
    # answer_if's value may be a list: one of them picked for the case (a chain of name tests, each name the one
    # matched in some cases); rng is drawn only then, so other specs' cases are unchanged.
    aif_ = {a: (i, rng.choice(v) if isinstance(v, (list, tuple)) else v, w) for a, (i, v, w) in s.get('answer_if', {}).items()}
    subs_ = []
    for at, off, size, flds, vals in s.get('sub_blocks', ()):
        # sub_blocks: [(argument or ('g', address), offset, bytes, [(offset, kind)], [(offset, [values])])]: a fresh
        # block of that size (random words) put at the argument's (or the global's) offset, its fields seeded as fields
        # and field_values are (an object a pointer leads to: a ped's car, a model info in a table).
        b = c.big(size)
        subs_.append(b)
        base = at[1] if isinstance(at, tuple) else args[at]
        c.put((base + off) & 0xFFFFFFFF, struct.pack('>I', b))
        for o2, kind in flds:
            # sub_always: the sub-blocks' fields seeded in every case (floats a loop steps through, say).
            if s.get('sub_always') or rng.random() < 0.9:
                c.glob((b + o2) & 0xFFFFFFFF, 4, kind)
        for o2, vs in vals:
            # sub_vals_always: the sub-blocks' field_values in every case (a count a loop runs to, which must stay in the block).
            if s.get('sub_vals_always') or rng.random() < 0.85:
                # A value ('sub', k) is the address of sub-block k (made before this one): a block that points at another.
                v_ = rng.choice(vs)
                v_ = subs_[v_[1]] if isinstance(v_, tuple) else v_
                c.put((b + o2) & 0xFFFFFFFF, struct.pack('>I', v_ & 0xFFFFFFFF))
    for i, start_off, end_off, most, kind in s.get('arrays', ()):
        # arrays: [(argument, start offset, end offset, most, kind)]: a fresh block of 0..most items of that arg kind,
        # its start and end (start + 4 x count) put at the argument's offsets (a vector a loop walks to its end).
        n = rng.randrange(most + 1)
        b = c.big(max(4 * most, 16))
        if n:
            c.put(b, b''.join(struct.pack('>I', c.arg(kind) & 0xFFFFFFFF) for _ in range(n)))
        c.put((args[i] + start_off) & 0xFFFFFFFF, struct.pack('>I', b))
        c.put((args[i] + end_off) & 0xFFFFFFFF, struct.pack('>I', (b + 4 * n) & 0xFFFFFFFF))
    for i, offs, last, kind in s.get('chains', ()):
        # A chain of pointers through blocks from an argument, then a seeded word at its end.
        base = args[i]
        for off in offs:
            b = rng.choice(c.blocks)
            c.put((base + off) & 0xFFFFFFFF, struct.pack('>I', b))
            base = b
        c.glob((base + last) & 0xFFFFFFFF, 4, kind)
    floats = [bitsf32(c.word()) if rng.random() < 0.2 else rng.choice((0.0, 1.0, rng.uniform(-100, 100)))
              for _ in range(s['floats'])]
    if s.get('float_finite'):
        # float_finite: no float a random word (never a NaN or infinity, for code whose NaN operand order isn't the point).
        floats = [rng.choice((0.0, 1.0, rng.uniform(-100, 100))) for _ in range(s['floats'])]
    if 'float_range' in s:
        # Floats in a range (a size a recursion must get under, say).
        floats = [rng.uniform(*s['float_range']) for _ in range(s['floats'])]
        # float_values: exact floats most cases take (a test for exactly 0 or 1, which a range never hits).
        # float_sets: whole sets of float arguments most cases take (a box that holds its points, which independent picks never make).
        if 'float_sets' in s and rng.random() < 0.85:
            floats = list(rng.choice(s['float_sets']))
        if 'float_values' in s and rng.random() < 0.7:
            floats = [rng.choice(s['float_values']) for _ in range(s['floats'])]
    floats = [bitsf32(f32bits(f)) for f in floats]
    c.fargs = list(floats)
    for i, rate in s.get('arg_zero', {}).items():
        # arg_zero: {argument: share}: that share of cases pass 0 for the argument (its fields were seeded first).
        if rng.random() < rate:
            args[i] = 0
    # v1: a vector argument (four floats in v1), handed to ours as four more integer arguments.
    # v1: a count (True for 1) of vector arguments v1.., each handed to ours as four more integer arguments.
    v1 = [f32bits(rng.uniform(-50, 50)) for _ in range(4 * int(s.get('v1', 0)))]
    # v_scale: {vector index: [scales]}: that vector's lanes drawn again times a scale chosen per case (0, or tiny, for a degenerate path).
    for vi_, sc_ in s.get('v_scale', {}).items():
        k_ = rng.choice(sc_)
        v1[4 * vi_:4 * vi_ + 4] = [f32bits(rng.uniform(-50, 50) * k_) for _ in range(4)]
    # v_splat: [vector index]: that vector's four lanes its first lane's float (a scalar the caller splatted with
    # vspltw, as 0x828FF940 does a blend target's weight).
    for vi_ in s.get('v_splat', ()):
        v1[4 * vi_:4 * vi_ + 4] = [v1[4 * vi_]] * 4
    # writes_any: {callee: [(argument, offset, [words])]}: as writes_on with a word picked for this case; a word
    # 'B' is a fresh 4 KB block's address (an array the callee hands back through a pointer).
    if 'writes_any' in s:
        wo = dict(s.get('writes_on', {}))
        pick_ = lambda w_: (lambda v_: c.big(0x1000) if v_ == 'B' else v_)(rng.choice(w_))
        for a_, on_ in s['writes_any'].items():
            wo[a_] = list(wo.get(a_, [])) + [(i_, o_, pick_(w_)) for i_, o_, w_ in on_]
        s = dict(s, writes_on=wo)
    # writes_seq: {callee: [(argument, offset, [words] or fn(rng) -> word)]}: each call of the callee writes the next
    # of a run of words picked for this case, a fresh one each call (a reader handed a buffer again and again: a
    # mesh's vertices, read one by one); both sides take the same run in call order.
    pick_seq_ = lambda w_: w_(rng) if callable(w_) else rng.choice(w_)
    wseq_ = {a_: [(i_, o_, [pick_seq_(w_) & 0xFFFFFFFF for _ in range(512)]) for i_, o_, w_ in on_]
             for a_, on_ in s.get('writes_seq', {}).items()}
    # A build's own runs for this case (c.writes_seq, the same shape with the words given): vertex data the build
    # traces itself (a spec's flip_bound reading what it laid out).
    wseq_.update({a_: [(i_, o_, [w_ & 0xFFFFFFFF for w_ in ws_]) for i_, o_, ws_ in on_]
                  for a_, on_ in getattr(c, 'writes_seq', {}).items()})
    wseq_n = {}
    # dflts: a list for a callee is that callee's default picked for this case.
    if any(isinstance(v_, list) for v_ in s.get('dflts', {}).values()):
        s = dict(s, dflts={a_: rng.choice(v_) if isinstance(v_, list) else v_ for a_, v_ in s['dflts'].items()})
    # The random write goes on its own 'sr' line (with the Q / KW / KF lines) when a callee is exempt from it or the
    # builder kept words from it; merged into the scripted writes, neither side could tell it apart to drop it.
    split = 'no_writes_for' in s or bool(getattr(c, 'keep_words', ())) or bool(getattr(c, 'keep_for', {}))
    answers = []
    # answers_min: the fewest scripted answers a case gets (a callee whose answer the caller needs every time).
    # answer_prefix: [[words]]: one list picked per case, its words the first answers (None: the answer as generated), for a caller
    # whose first answers each need a kind of value (a message kind, then a pointer) and later ones pointers.
    # A callable answer_prefix (rng, c, args) picks the case's list itself, after the build (prefixes that depend on what the
    # build laid out).
    prefix = (s['answer_prefix'](rng, c, args) if callable(s['answer_prefix']) else rng.choice(s['answer_prefix']))         if 'answer_prefix' in s else ()
    if 'answer_prefix_arg' in s and not args[s['answer_prefix_arg']]:
        prefix = ()   # answer_prefix_arg: the argument that must be non-zero for the prefix to apply (0: its calls never happen)
    for qi in range(rng.randrange(s.get('answers_min', 0), max(s.get('answers', 12), s.get('answers_min', 0) + 1))):
        # float_answers: (lo, hi): every answer a float in the range (or 0.0), for a caller that loops on the value.
        w = f32bits(rng.choice((0.0, rng.uniform(*s['float_answers'])))) if 'float_answers' in s else c.word()
        if 'answer_nodes' in s:
            # answer_nodes: [nodes as answer_tree's]: every answer one of them, laid out fresh (a callee called again and again, a line reader).
            nd = rng.choice(s['answer_nodes'])
            w = c.big(nd.get('_n', 0x100))
            plant(w, nd)
        if s.get('ptr_answers') and rng.random() < s.get('ptr_rate', 0.7):
            # ptr_answers: most answers (ptr_rate of them, 0.7) a block (a callee that gives an object the caller reads); a list of offsets:
            # a fresh 4 KB object whose words at those offsets point to fresh 4 KB objects.
            pa = s['ptr_answers']
            if pa is True:
                w = rng.choice(c.blocks)
            else:
                w = c.big(0x1000)
                for off in pa:
                    c.put(w + off, struct.pack('>I', c.big(0x1000)))
                for off in s.get('ptr_small', ()):
                    # ptr_small: [offsets] of those fresh objects given a small count 0..3 (a loop bound the caller reads).
                    c.put(w + off, struct.pack('>I', rng.randrange(4)))
        # obj_answers: every answer an object (a block whose +0 is the vtable block: a callee giving an object the
        # caller then calls through).
        if s.get('obj_answers'):
            w = c.obj()
        if s.get('answer_nodenorm') and (w & 0x7F800000 == 0 and w & 0x7FFFFF or w & 0x7F800000 == 0x7F800000):
            # answer_nodenorm: no answer whose bits are a denormal, infinite or NaN float (as a float result the
            # recompiled exe flushes the first and makes x86 NaNs from the others, which the console does not): the
            # lowest exponent bit is turned over.
            w ^= 0x00800000
        # answer_values: [words] a third of the answers take (task type codes a caller compares against).
        if 'answer_values' in s and rng.random() < 0.35:
            w = rng.choice(s['answer_values'])
        # answer_zero: a share of the scripted answers 0 (a caller that tests answer after answer, each a way out).
        if 'answer_zero' in s and rng.random() < s['answer_zero']:
            w = 0
        if qi < len(prefix) and prefix[qi] is not None:
            w = prefix[qi]
        # answer_blocks: {call number: [(offset, [words])]}: that call's answer a fresh object (its +0 the vtable block) with a word (one of
        # them) put at each offset: an object whose field the caller then reads.
        if qi in s.get('answer_blocks', {}):
            w = c.big(0x100)
            c.put(w, struct.pack('>I', c.vt))
            for off_, ws_ in s['answer_blocks'][qi]:
                c.put(w + off_, struct.pack('>I', rng.choice(ws_)))
        # answer_range: (lo, hi): every scripted answer a word in lo..hi-1 (a count the caller loops over).
        if 'answer_range' in s:
            w = rng.randrange(*s['answer_range'])
        writes = []
        # answer_lines: (argument, [text lines]): every answer 1 and a line (one of them) written at that argument (a line reader).
        if 'answer_lines' in s:
            w = 1
            ln = rng.choice(s['answer_lines'][1]).encode() + b'\0\0\0\0'
            for k_ in range(0, len(ln) // 4 * 4, 4):
                writes.append((s['answer_lines'][0], k_, struct.unpack('>I', ln[k_:k_ + 4])[0]))
        # answer_fill: [(argument, offset, kind)]: each scripted answer also writes a fresh value of that kind at the
        # callee's argument + offset (a callee that fills a caller's array of objects, say).
        for i, off, kind in s.get('answer_fill', ()):
            # kind 'fn': one of the fake functions (a callback the caller then runs); 'f' a float in -50..50 (a
            # result the callee writes through a pointer).
            # A dict: a fresh object laid out as a tree node (an entity the callee hands back), a list one of them.
            nd_ = rng.choice(kind) if isinstance(kind, list) else kind
            if isinstance(nd_, int):
                # An int (one of a list): that word (an index into a table the caller then reads).
                writes.append((i, off, nd_ & 0xFFFFFFFF))
                continue
            if isinstance(nd_, dict):
                b_ = c.big(nd_.get('_n', 0x100))
                plant(b_, nd_)
                writes.append((i, off, b_))
                continue
            writes.append((i, off, rng.choice(FAKE_FNS) if nd_ == 'fn' else
                           f32bits(rng.uniform(-50, 50)) if nd_ == 'f' else c.arg(nd_)))
        rand = []
        if rng.random() < 0.15 and not s.get('no_writes'):
            rand.append((rng.randrange(0, 2), rng.choice((0, 4, 8, 0x10)), c.word()))
        if split:
            # The random write on its own 'sr' line, so ours can drop it for the exempt callees and kept words too.
            answers.append((w, writes, rand))
            c.lines.append(f's {w & 0xFFFFFFFF:x} {len(writes):x}' + ''.join(f' {i:x} {o:x} {v:x}' for i, o, v in writes))
            for i, o, v in rand:
                c.lines.append(f'sr {i:x} {o:x} {v:x}')
        else:
            writes = writes + rand
            answers.append((w, writes, []))
            c.lines.append(f's {w & 0xFFFFFFFF:x} {len(writes):x}' + ''.join(f' {i:x} {o:x} {v:x}' for i, o, v in writes))
    if split:
        c.lines.append('Q ' + ' '.join(f'{a:x}' for a in s.get('no_writes_for', {})))
        # keep_words: the case's words the random write never lands on (the builder's c.keep_words: an object's
        # vtable word, which only its constructor writes).
        c.lines.append('KW ' + ' '.join(f'{a:x}' for a in getattr(c, 'keep_words', ())))
        # keep_for (the builder's c.keep_for, {callee: [words]}): words only that callee's random write never lands on
        # (a word the real callee is shown not to write, which another stub may).
        for a_, ws_ in getattr(c, 'keep_for', {}).items():
            c.lines.append(f'KF {a_:x} ' + ' '.join(f'{w_:x}' for w_ in ws_))
    keep = set(getattr(c, 'keep_words', ()))
    keep_for = {a_: set(ws_) for a_, ws_ in getattr(c, 'keep_for', {}).items()}
    # bump_on: {callee: global}: each call of that (stubbed) callee adds one to the word at the global, on both sides,
    # as the real callee does (a draw command's constructor taking a serial from the running command count).
    for a_, g_ in s.get('bump_on', {}).items():
        c.lines.append(f'B {a_:x} {g_:x}')
    # answer_order: [callees]: an order function answered 1 when its first logged word is below its second (unsigned),
    # 0 otherwise, on both sides, so a sort's answers are a consistent order (scripted ones can contradict each other).
    if s.get('answer_order'):
        c.lines.append('O ' + ' '.join(f'{a:x}' for a in s['answer_order']))
    log, queue = [], list(answers)
    c.floats.answered = []   # step_bound: each logged call's answer, in log order (kept only when a spec names the key)
    # show_sp: {callee: [(delta, bytes)]}: the memory at the entry r1 + delta, logged with each call (arguments passed
    # on the stack). writes_sp: {callee: [(delta, [words])]}: each call also writes there a word picked for this case.
    show_abs = {a: [((sp_entry + d) & 0xFFFFFFFF, n) for d, n in on] for a, on in s.get('show_sp', {}).items()}
    # Every hooked callee's stack arguments (stack_args.txt) compared too, read at the caller's frame (RR_NO_STACK=1: not).
    if not os.environ.get('RR_NO_STACK') and fn in STACK_FRAME:
        for a in s['calls']:
            for off in STACK_READS.get(a, ()):
                show_abs.setdefault(a, []).append(((sp_entry - STACK_FRAME[fn] + off) & 0xFFFFFFFF, 4))
    # writes_sp: {callee: [(delta from the entry r1, [words or tree nodes])]}: a word in the callee's caller's frame written by every
    # such call; a dict node is a fresh block planted as tree nodes are (a result a probe hands back through a frame slot).
    def _sp_word(w):
        if isinstance(w, dict):
            blk = c.big(w.get('_n', 0x100))
            plant(blk, w)
            return blk
        return w
    writes_abs = {a: [((sp_entry + d) & 0xFFFFFFFF, _sp_word(rng.choice(ws))) for d, ws in on] for a, on in s.get('writes_sp', {}).items()}
    # writes_at: {callee: [(address, [words])]}: a word written at a fixed address by every such call (a stop flag a thread's loop tests).
    for a, on in s.get('writes_at', {}).items():
        writes_abs.setdefault(a, []).extend((at, rng.choice(ws)) for at, ws in on)
    # writes_arg: {callee: [(case argument, offset, [words])]}: a word at that argument of the case + offset written by every such
    # call (a field of the ped the case is given that a callee clears or sets: a pointer a function reads again after the call); a
    # word 'B' is a fresh 4 KB block's address. An argument of 0 (a case without the struct) gets no write.
    for a, on in s.get('writes_arg', {}).items():
        for k, off, ws in on:
            v_ = rng.choice(ws)
            if not args[k]:
                continue
            writes_abs.setdefault(a, []).append(((args[k] + off) & 0xFFFFFFFF, c.big(0x1000) if v_ == 'B' else v_))
    # writes_rise: {callee: [(delta, [first words], step)]}: at the entry r1 + delta each call writes a word, one step up from the last
    # call's (numbers a caller wants rising from line to line).
    writes_rise = {a: [[(sp_entry + d) & 0xFFFFFFFF, rng.choice(ws), st] for d, ws, st in on] for a, on in s.get('writes_rise', {}).items()}
    # writes_at_rise: {callee: [(address, [first words], step)]}: as writes_rise, at a fixed address (a word another thread moves
    # on by a step at each yield, so a wait loop runs more than once).
    for a, on in s.get('writes_at_rise', {}).items():
        writes_rise.setdefault(a, []).extend([at, rng.choice(ws), st] for at, ws, st in on)
    writes_rise0 = {a: [tuple(e) for e in on] for a, on in writes_rise.items()}  # as they start: the run moves them on
    # A write to an argument + 0 of a call whose r3 is the object whose vtable it reads is fine: both sides do it.

    seq = list(s.get('vt_seq', ()))
    vt3 = (tuple(s['vt']) + (0,))[:3]

    def hook_for(addr, ni, nf, nv=0):
        def fn(regs):
            if addr in FAKE_FNS and addr not in s['calls']:
                k = len([l for l in log if int(l.split('(')[0], 16) in FAKE_FNS])
                ni_, nf_, nv_ = (tuple(seq[k]) + (0,))[:3] if k < len(seq) else vt3
            else:
                ni_, nf_, nv_ = ni, nf, nv
            # calls_when: {callee: [(register, value, registers, floats)]}: what this call compares when a register has that value
            # (a varargs callee whose arguments differ by format).
            for rg, val, ni2, nf2 in s.get('calls_when', {}).get(addr, ()):
                if arg_word(g, regs, rg) == val:
                    ni_, nf_ = ni2, nf2
            vals = [arg_word(g, regs, i) for i in (ni_ if isinstance(ni_, tuple) else range(3, 3 + ni_))]
            fs = [f32bits(regs.fpr[1 + i]) for i in range(nf_)]
            # A third count: the vector registers v1.. the call is given, every lane.
            vs = ''.join('{' + ','.join(f'{regs.vr[1 + j][VR_LANE[i]] & 0xFFFFFFFF:x}' for i in range(4)) + '}'
                         for j in range(nv_))
            # show_mem: {callee: [(register, bytes)]}: the memory those pointer arguments point at, as the call sees it.
            for rg, nb, *off_ in s.get('show_mem', {}).get(addr, ()):
                # an optional fourth number: any register, whose value is the byte count in place of nb (magpie
                # 2026-11-23; e.g. 0x828C8A50's value is 4, 16 or 64 bytes by its r7: (6, 0, 0, 7)). A count of 0 or
                # less, or over 256, stops the run: a spec never compares fewer bytes than the call hands over.
                if len(off_) > 1:
                    nb = regs.gpr[off_[1]] & 0xFFFFFFFF
                    if nb == 0 or nb >= 0x80000000 or nb > 256:
                        raise RuntimeError(f'show_mem: {addr:08X} r{off_[1]} byte count {nb:#x} is not 1..256')
                off_ = (off_[0] if off_ else 0)   # an optional third number: the bytes shown start that far past the register's pointer
                try:
                    if (regs.gpr[rg] + off_) & 0xFFFFFFFF < 0x10000:
                        # A null pointer (the null page): nothing shown, on both sides (the exe would fault reading it,
                        # dropping a case whose call is fine: a callee that takes none there).
                        vs += '<?>'
                    elif nb == 0:
                        # 0 bytes: the text there, up to and with its zero (a path argument; what lies past it is
                        # no part of it).
                        at_, t_ = (regs.gpr[rg] + off_) & 0xFFFFFFFF, b''
                        while len(t_) < 0x1000:
                            b_ = g.read((at_ + len(t_)) & 0xFFFFFFFF, 1)
                            t_ += b_
                            if b_ == b'\0':
                                break
                        vs += '<' + t_.hex() + '>'
                    else:
                        vs += '<' + g.read((regs.gpr[rg] + off_) & 0xFFFFFFFF, nb).hex() + '>'
                except GuestError:
                    vs += '<?>'
            for at, nb in show_abs.get(addr, ()):
                vs += '<' + g.read(at, nb).hex() + '>'
            log.append(f"{addr:x}({','.join(f'{v:x}' for v in vals)})[{','.join(f'{v:x}' for v in fs)}]{vs}")
            CALLCOUNT[addr] = CALLCOUNT.get(addr, 0) + 1
            if addr in s.get('bump_on', {}):
                g_ = s['bump_on'][addr]
                g.write(g_, ((int.from_bytes(g.read(g_, 4), 'big') + 1) & 0xFFFFFFFF).to_bytes(4, 'big'))
            # fixed: {callee: answer}: a callee that always gives that answer and takes none of the scripted ones.
            if each_q.get(addr):
                w, writes = each_q[addr].pop(0), []
            elif addr in s.get('answer_order', ()):
                w, writes = int(len(vals) > 1 and vals[0] < vals[1]), []
            elif addr in fixed:
                w, writes = fixed[addr], []
            else:
                # dflts: {callee: answer} once the scripted answers are used up (a walk that ends on -1, say).
                w, writes, rand = queue.pop(0) if queue else (s.get('dflts', {}).get(addr, s.get('dflt', 0)), [], [])
                if addr not in s.get('no_writes_for', {}):
                    kept = keep | keep_for.get(addr, set())
                    writes = writes + [r for r in rand if r[0] >= len(vals) or (vals[r[0]] + r[1]) & 0xFFFFFFFF not in kept]
                # fill_only: [callees]: a scripted answer's register writes (100 + r) only for these (the others'
                # registers may hold the caller's own buffers, which no real callee writes).
                if s.get('fill_only') and addr not in s['fill_only']:
                    writes = [w_ for w_ in writes if w_[0] < 100]
            # answer_if: {callee: (argument index, value, answer)}: that answer when the argument has that value (a failed
            # allocation's request, whose memory the caller would otherwise walk).
            if addr in aif_ and vals[aif_[addr][0]] == aif_[addr][1]:
                w, writes = aif_[addr][2], []
            # answer_self: {callee: register}: the callee answers that register of its own (a reader that fills the
            # buffer it is handed and gives it back), whatever else it would answer; its writes stay.
            if addr in s.get('answer_self', {}):
                w = regs.gpr[s['answer_self'][addr]] & 0xFFFFFFFF
            if s.get('step_bound'):
                c.floats.answered.append(w & 0xFFFFFFFF)
            # answer_floats: {callee: [(offset, size)]}: what its answer points at holds floats there (a command it
            # hands out, which the caller fills), where two NaNs agree.
            for off, n in s.get('answer_floats', {}).get(addr, ()):
                c.floats.update(range((w + off) & ~3 & 0xFFFFFFFF, (w + off + n) & 0xFFFFFFFF, 4))
            if addr in wseq_:
                k_ = wseq_n.get(addr, 0)
                wseq_n[addr] = k_ + 1
                writes = writes + [(i_, o_, ws_[k_ % len(ws_)]) for i_, o_, ws_ in wseq_[addr]]
            if addr in s.get('writes_on', {}):
                on = s['writes_on'][addr]
                writes = writes + [(e[0], e[1], e[2] if len(e) > 2 else w) for e in (on if isinstance(on, list) else [on])]
            for i, off, v in writes:
                # ('arg', k, add): the case's argument k plus add (a cursor put back into the caller's own block).
                if isinstance(v, tuple):
                    v = (args[v[1]] + v[2]) & 0xFFFFFFFF
                # An argument index 100 + r: register r itself, compared or not (an output buffer on the caller's stack,
                # whose address differs between the exe's frames and ours).
                at = (arg_word(g, regs, i - 100) + off) & 0xFFFFFFFF if i >= 100 else (vals[i] + off) & 0xFFFFFFFF if i < len(vals) else 0
                # Not into the unmapped low page, nor the top 64 KB (a raise here would run the real function).
                if 0x10000 <= at < 0xFFFF0000:
                    try:
                        g.write(at, struct.pack('>I', v))
                    except GuestError:
                        pass
            # relist_on: {callee: [(from_list, to_list)]}: the stub moves its r3 item from one counted two-way list to
            # another, writing the list words 0x824E2FC8 and 0x824E2F80 write (the real callee's own moves; the spec
            # cites its instructions). A list: +0 count, +4 head, +8 tail; an item: +0 next, +4 prev.
            # list_ops: {callee: 'push' | 'remove'}: the stub is a list function itself (0x824E2F80 / 0x824E2FC8): r4
            # pushed onto or taken off the counted two-way list r3, the same words written (both sides).
            if addr in s.get('list_ops', {}) and len(vals) >= 2:
                _list_op(g, s['list_ops'][addr] == 'push', vals[0], vals[1])
            for from_, to_ in s.get('relist_on', {}).get(addr, ()):
                # The item as the call was made (its logged r3; the answer may already be in r3).
                _relist(g, from_, to_, vals[0] if vals else arg_word(g, regs, 3))
            # tol_scale_calls: {callee: (argument, size)}: the floats it leaves at the argument (a matrix it builds)
            # count towards the case's coordinate scale.
            if addr in s.get('tol_scale_calls', {}):
                ai_, sz_ = s['tol_scale_calls'][addr]
                try:
                    for k_ in range(0, sz_, 4):
                        v_ = bitsf32(int.from_bytes(g.read((vals[ai_] + k_) & 0xFFFFFFFF, 4), 'big'))
                        if math.isfinite(v_):
                            c.floats.scale = max(c.floats.scale, abs(v_))
                except GuestError:
                    pass
            for at, v in writes_abs.get(addr, ()):
                g.write(at, struct.pack('>I', v))
            for e_ in writes_rise.get(addr, ()):
                g.write(e_[0], struct.pack('>I', e_[1]))
                e_[1] = (e_[1] + e_[2]) & 0xFFFFFFFF
            # noreturn: {callees} that never come back (a thread's exit): the run ends there.
            if addr in s.get('noreturn', ()):
                g.set('LR', RETURN)
            # keeps_r3: callees that leave r3 alone (the stack probe; 0x82571620 from 0x82573A88's copy loop), whatever they answer.
            # answer_sext: callees giving a signed 32-bit value (the kernel's NTSTATUS), sign-extended into r3 as the
            # console's callee leaves it (a caller testing it with a 64-bit compare, `or.`, sees a failure as negative).
            if addr not in s.get('keeps_r3', ()):
                regs.gpr[3] = w | 0xFFFFFFFF00000000 if addr in s.get('answer_sext', ()) and w & 0x80000000 else w
            if addr not in s.get('keeps_f1', ()):
                regs.fpr[1] = bitsf32(w & 0xFFFFFFFF)
            return True
        return fn

    # trap_pass: a trap instruction passes over (the debug break a running game has no debugger for).
    g.trap_pass = s.get('trap_pass', False)
    if os.environ.get('RR_PCCOV') and g.seen_pcs is None:
        g.seen_pcs = set()
    g.unhook_all()
    for a, cs in s['calls'].items():
        if a in getattr(c, 'snap_inline', ()):
            continue  # a snapshot case's real callee (the snap knob's 'inline'): run, not answered
        h = hook_for(a, *cs)
        if a == fn:
            # A function that calls itself: the outer call runs, the calls it makes to itself are answered.
            entered = []

            def h(regs, h=h, entered=entered):
                if not entered:
                    entered.append(1)
                    return False
                return h(regs)
        g.hook(a, h)
    for a in FAKE_FNS:
        if a not in s['calls'] and a != fn:
            g.hook(a, hook_for(a, *vt3))
    # Store-conditionals in the function: ppcrun keeps no reservation, so the lwarx / stwcx. retry loop would spin for
    # ever. Each is done as a single thread always succeeds (as checks/atomic_exchange.py patches it): the store made,
    # CR0 EQ set, and the instruction skipped (a return to the next one, LR put back there).
    # ldarx is a plain 64-bit load, mfmsr gives 0 and mtmsrd does nothing. One hook per address, as an instruction
    # can both follow one of these (LR put back) and be one.
    _special = dict(store_conditionals(fn))
    # sc_also: [callees] run natively whose store-conditionals (and ldarx / mfmsr / mtmsrd) are done the same way.
    for f_ in s.get('sc_also', ()):
        _special.update(store_conditionals(f_))
    _saved_lr = []
    for a in sorted(set(_special) | {x + 4 for x in _special}):
        def sc(regs, a=a, w=_special.get(a)):
            if a in COV_BLOCKS.get(fn, ()):
                COV_SEEN.add(a)
            if _saved_lr and a - 4 in _special:
                g.set('LR', _saved_lr.pop())
            if w is None:
                return False
            xo, rs, ra, rb = (w >> 1) & 0x3FF, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
            ea = ((regs.gpr[ra] if ra else 0) + regs.gpr[rb]) & 0xFFFFFFFF
            if xo == 150:
                g.write(ea, struct.pack('>I', regs.gpr[rs] & 0xFFFFFFFF))
                g.set('cr0', 2)
            elif xo == 214:
                g.write(ea, struct.pack('>Q', regs.gpr[rs] & 0xFFFFFFFFFFFFFFFF))
                g.set('cr0', 2)
            elif xo == 84:
                regs.gpr[rs] = struct.unpack('>Q', g.read(ea, 8))[0]
            elif xo == 83:
                regs.gpr[rs] = 0
            _saved_lr[:] = [g.get('LR')]
            g.set('LR', a + 4)
            return True
        g.hook(a, sc)
    # tb_at: the instructions after an mftb, where r11 is set to tb_value (ppcrun's time base stays 0, and the exe spins on that).
    for a in s.get('tb_at', ()):
        # The register the mftb before wrote (r11 when the instruction before isn't one).
        _w = struct.unpack('>I', g.read(a - 4, 4))[0]
        _rd = (_w >> 21) & 31 if _w >> 26 == 31 and (_w >> 1) & 0x3FF == 371 else 11
        # tb_value a list: each reading takes the next value, the last repeating (a spin on the time base driven both ways).
        def tbh(regs, v=s['tb_value'], rd=_rd, seen=[0]):
            if isinstance(v, (list, tuple)):
                regs.gpr[rd] = v[min(seen[0], len(v) - 1)]
                seen[0] += 1
            else:
                regs.gpr[rd] = v
            return False
        g.hook(a, tbh)
    # RR_BLOCKS: which branch targets of the function the exe reaches (a check that never gets there proves nothing there).
    for a in COV_BLOCKS.get(fn, ()):
        # (An address the store-conditional hooks have counts itself there.)
        if a not in s['calls'] and a not in _special and a - 4 not in _special:
            g.hook(a, lambda regs, a=a: COV_SEEN.add(a) or False)
    # stop_at: (head, n): a function that never returns (a thread's body) ends at the n-th arrival at its loop's head.
    if s.get('stop_at'):
        head, last = s['stop_at']
        arrivals = [0]
        def stop_here(regs):
            COV_SEEN.add(head)
            arrivals[0] += 1
            if arrivals[0] < last:
                return False
            g.set('LR', RETURN)
            return True
        g.hook(head, stop_here)
    # drop_when: {pc: test(g, regs)}: the case is dropped, not compared, when the exe reaches pc with the test true: a
    # path only input the game never has takes (a corrupt stream ours turns down with an error, where the exe carries on).
    for a, test in s.get('drop_when', {}).items():
        def drop_here(regs, a=a, test=test, prev=g.hooks.get(a)):
            if test(g, regs):
                raise Dropped(f'{a:#010x}: a path only input the game never has takes')
            return prev(regs) if prev else False
        g.hook(a, drop_here)
    if s.get('est_sites') and EST[0]:
        import estkey
        estkey.guest_hooks(g, s['est_sites'], EST[0], s.get('est_decisions', ()), EST[1])
    regs = Regs()
    for i, v in enumerate(args):
        # From the ninth on, an argument is the upper half of r3..r10 (a value passed by value in 64 bits).
        if i < 8:
            regs.gpr[3 + i] = v
        else:
            regs.gpr[3 + i - 8] |= (v & 0xFFFFFFFF) << 32
    for i, v in enumerate(floats):
        regs.fpr[1 + i] = v
    for i, w in enumerate(v1):
        regs.vr[1 + i // 4][VR_LANE[i % 4]] = w
    regs.gpr[1] = sp_entry
    regs.gpr[13] = 0x7FFF0000
    if s.get('regs'):
        # regs: {register: offset} the register points at a fresh 32 KB block plus that offset: a pointer the game's
        # callers keep in a callee-saved register and the function loads its data through (0x82939D98's switch targets
        # read -0x6210(r19), and with r19 0 the console faulted on that load, so the switch's targets never ran).
        blk = g.alloc(0x8000)
        for rg, off in s['regs'].items():
            regs.gpr[rg] = (blk + off) & 0xFFFFFFFF
    regs.lr = 0
    g.track_writes(True)
    import time
    g.deadline = time.monotonic() + CASE_SECS
    try:
        g.call_regs(s.get('enter', fn), regs, keep_stack=True)
    except GuestError as err:
        g.deadline = None
        DROPS[type(err).__name__] = DROPS.get(type(err).__name__, 0) + 1
        if os.environ.get('RR_FAULTS') or (type(err).__name__ == 'Unsupported' and DROPS['Unsupported'] == 1):
            print(f'  {type(err).__name__}: {err}', file=sys.stderr)
            if os.environ.get('RR_FAULTS') == '2':
                print('    calls so far:', ' '.join(log), '| answers:', [hex(x[0]) for x in answers], file=sys.stderr)
        g.track_writes(False)
        for a, data in g.writes(include_stack=True):
            # Each written range put back in one go (byte by byte only where that fails: a fault's writes can be large).
            back = bytes(image[x - IMAGE_BASE] if 0 <= x - IMAGE_BASE < len(image) else 0
                         for x in ((a + i) & 0xFFFFFFFF for i in range(len(data))))
            try:
                g.write(a, back)
                continue
            except GuestError:
                pass
            for i in range(len(data)):
                x = (a + i) & 0xFFFFFFFF
                try:
                    g.write(x, back[i:i + 1])
                except GuestError:
                    pass
        g.fill = None
        c.unseed(image)
        c.mem.clear()
        return None
    g.deadline = None
    g.track_writes(False)
    if g.fill is not None:
        # A snapshot case: the pages the exe took from the snapshot, as they were before it ran, seeded for ours too.
        import snapseed
        fill_, g.fill = g.fill, None
        for n_ in g.filled:
            b_ = fill_(n_)
            c.mem.put(n_ * 0x1000, b_)
            c.lines.append(f'm {n_ * 0x1000:x} {b_.hex()}')
    # timebase: the global the exe stored it in, or 'guest': ppcrun's own last reading (a port with no stored copy).
    # 'value': the spec's tb_value (the exe's every mftb answered with it through tb_at; a list: its last, the reading
    # the exe goes on with).
    _tbv = s.get('tb_value')
    _tbv = _tbv[-1] if isinstance(_tbv, (list, tuple)) else _tbv
    tb = (g._tb if s['timebase'] == 'guest' else _tbv if s['timebase'] == 'value' else g.read_u64(s['timebase'])) if 'timebase' in s else None
    changed, sent = {}, set()
    for a, data in g.writes():
        # tu8guest reports only the bytes whose value changed: ours may write the same value over an image byte the
        # exe left alone, so give ours the image bytes of every 16-byte block touched.
        for blk in range((a & ~15), a + len(data), 16):
            for x in range(blk, blk + 16):
                x &= 0xFFFFFFFF
                if x in sent or x in c.mem or not 0 <= x - IMAGE_BASE < len(image):
                    continue
                sent.add(x)
                if image[x - IMAGE_BASE]:
                    c.lines.append(f'm {x:x} {image[x - IMAGE_BASE]:02x}')
        for i, b in enumerate(data):
            x = (a + i) & 0xFFFFFFFF
            if 0x70000000 <= x < 0x70400000 or x >= 0xFFFF0000:
                continue
            init = c.mem.get(x)
            if init is None:
                init = image[x - IMAGE_BASE] if 0 <= x - IMAGE_BASE < len(image) else 0
            if b != init:
                changed[x] = b
        # Put the bytes back for the next case (tu8g_reset restores only the image, and only the heap's start is
        # cleared).
        for i in range(len(data)):
            x = (a + i) & 0xFFFFFFFF
            if not (0x70000000 <= x < 0x70400000 or x >= 0xFFFF0000):
                try:
                    g.write(x, bytes([image[x - IMAGE_BASE] if 0 <= x - IMAGE_BASE < len(image) else 0]))
                except GuestError:
                    pass
    c.unseed(image)
    ret = s['ret']
    res = (f'{regs.gpr[3] & 0xFFFFFFFF:x}' if ret == 'r3' else f'{f32bits(regs.fpr[1]):x}' if ret == 'f1' else '-')
    c.lines.append(f'x {fn:x} {sp_entry:x} {len(log)} ' + ' '.join(f'{v:x}' for v in args + v1) + ' ; ' +
                   ' '.join(f'{f32bits(v):x}' for v in floats))
    c.lines.append('t ' + ' '.join(f'{a:x}:{shown(cs[0])}:{cs[1]}' + (f':{cs[2]}' if len(cs) > 2 else '')
                                   for a, cs in s['calls'].items()) +
                   ' ' + ' '.join(f'{a:x}:{shown(vt3[0])}:{vt3[1]}:{vt3[2]}' for a in FAKE_FNS if a not in s['calls']))
    if 'timebase' in s:
        # The exe reads the time base (mftb), which the check does not control: ours gets what it stored.
        c.lines.append(f"T {tb:x}")
    if 'dflt' in s:
        c.lines.append(f"D {s['dflt']:x}")
    inline_ = list(s.get('inline', ())) + getattr(c, 'snap_inline', [])
    if inline_:
        # inline: [callees] the exe runs (not hooked) and ours runs by their ports (gta4_data::native): a chain in one check.
        c.lines.append('N ' + ' '.join(f'{a:x}' for a in inline_))
    for a, w in s.get('dflts', {}).items():
        c.lines.append(f"DA {a:x} {w:x}")
    if 'imports' in s:
        c.lines.append('I ' + ' '.join(f'{a:x}' for a in s['imports']))
    for a, whens in s.get('calls_when', {}).items():
        for rg, val, ni2, nf2 in whens:
            c.lines.append(f"CW {a:x} {rg} {val:x} {'.'.join(str(x) for x in ni2)}. {nf2}")
    for a, (i, v, w) in aif_.items():
        c.lines.append(f'AI {a:x} {i:x} {v & 0xFFFFFFFF:x} {w & 0xFFFFFFFF:x}')
    for a, w in fixed.items():
        c.lines.append(f'F {a:x} {w:x}')
    for a, q in each_all.items():
        c.lines.append(f'FE {a:x} ' + ' '.join(f'{w:x}' for w in q))
    for a, shows in s.get('show_mem', {}).items():
        c.lines.append(f'P {a:x} ' + ' '.join(':'.join(str(v) for v in sh) for sh in shows))
    for a, on in show_abs.items():
        c.lines.append(f'PA {a:x} ' + ' '.join(f'{at:x}:{nb:x}' for at, nb in on))
    for a, on in writes_abs.items():
        for at, v in on:
            c.lines.append(f'WA {a:x} {at:x} {v & 0xFFFFFFFF:x}')
    for a, on in writes_rise0.items():
        for at, v, st in on:
            c.lines.append(f'WR {a:x} {at:x} {v & 0xFFFFFFFF:x} {st & 0xFFFFFFFF:x}')
    if seq:
        c.lines.append('V ' + ' '.join(f'{e[0]}:{e[1]}' + (f':{e[2]}' if len(e) > 2 else '') for e in seq))
    for a, on in s.get('writes_on', {}).items():
        for e in (on if isinstance(on, list) else [on]):
            # (argument, offset) writes the answer there; (argument, offset, word) that word.
            w_ = e[2] if len(e) > 2 else None
            if isinstance(w_, tuple):
                w_ = args[w_[1]] + w_[2]
            c.lines.append(f'W {a:x} {e[0]:x} {e[1]:x}' + (f' {w_ & 0xFFFFFFFF:x}' if w_ is not None else ''))
    if s.get('fill_only'):
        c.lines.append('FO ' + ' '.join(f'{a_:x}' for a_ in s['fill_only']))
    for a_, op_ in s.get('list_ops', {}).items():
        c.lines.append(f'LO {a_:x} {int(op_ == "push")}')
    for a_, r_ in s.get('answer_self', {}).items():
        c.lines.append(f'AS {a_:x} {r_:x}')
    for a_, on_ in wseq_.items():
        for i_, o_, ws_ in on_:
            c.lines.append(f'WS {a_:x} {i_:x} {o_:x} ' + ' '.join(f'{w_:x}' for w_ in ws_))
    for a_, moves_ in s.get('relist_on', {}).items():
        for from_, to_ in moves_:
            c.lines.append(f'RL {a_:x} {from_:x} {to_:x}')
    c.lines.append('r ' + (ret or '-'))
    init = c.mem
    # The integer arguments, then the float ones (f1.. as floats): the hooks' `args`.
    c.floats.args = list(args) + list(getattr(c, 'fargs', []))
    # tol_out: [(argument, offset, size, tolerance)], tol_mem: [(address, size, tolerance)]: float words (world-space
    # points a plain-sum port makes where the console's vector unit rounds its dot product once) that may differ from
    # the console's by the tolerance: a size, or 'coord' (8 ulp of the case's largest input coordinate, at least
    # tol_floor, default 1e-5). Everything else (calls, decisions, the other memory) stays exact.
    # tol_scale_in: [(argument, offset, size)]: seeded input floats that count towards that scale.
    c.floats.tol_floor = s.get('tol_floor', 1e-5)
    for i, off, n_, t in s.get('tol_out', ()):
        if args[i]:
            a = (args[i] + off) & 0xFFFFFFFF
            for w in range(a & ~3, a + n_, 4):
                c.floats.tol[w] = t
    for a, n_, t in s.get('tol_mem', ()):
        for w in range(a & ~3, a + n_, 4):
            c.floats.tol[w] = t
    for i, off, n_ in s.get('tol_scale_in', ()):
        if args[i]:
            for k_ in range(0, n_, 4):
                at = (args[i] + off + k_) & 0xFFFFFFFF
                v_ = bitsf32(int.from_bytes(bytes(c.mem.get(at + j, 0) for j in range(4)), 'big'))
                if math.isfinite(v_):
                    c.floats.scale = max(c.floats.scale, abs(v_))
    # float_mem: [(address, size)] and float_out: [(argument, offset, size)]: memory the function writes floats to (its
    # outputs, a command it lays out), where two NaNs agree as they do in the 'f' globals and fields.
    for a, n in s.get('float_mem', ()):
        c.floats.update(range(a & ~3, a + n, 4))
    for i, off, n in s.get('float_out', ()):
        a = (args[i] + off) & 0xFFFFFFFF
        c.floats.update(range(a & ~3, a + n, 4))
    for a, n in s.get('ulp_mem', ()):
        c.floats.ulp.update(range(a & ~3, a + n, 4))
    for i, off, n in s.get('ulp_out', ()):
        a = (args[i] + off) & 0xFFFFFFFF
        c.floats.ulp.update(range(a & ~3, a + n, 4))
    # tol_ptr: [(global, offset, size, tolerance)]: the same at the block a seeded global points to (a phase the
    # function finds through a global). A tolerance of inf leaves the words out (a vector lane nothing reads); 'd' is a
    # plane's distance: max(1e-3, 8 ulp of the console's value); 'ulp' only the spec's ulp_n.
    # tol_fn: a function of the case's seeded memory (word at an address) giving [(address, size, tolerance)].
    if 'tol_fn' in s:
        rdw = lambda at: int.from_bytes(bytes(c.mem.get((at + k) & 0xFFFFFFFF, 0) for k in range(4)), 'big')
        for a, n, t in s['tol_fn'](rdw):
            for w_ in range(a & ~3, a + n, 4):
                c.floats.ulp.add(w_)
                c.floats.tol[w_] = t
    # tol_argptr: [(argument, pointer offset, offset, size, tolerance)]: at the block the argument's word points to.
    for i, po, off, n, t in s.get('tol_argptr', ()):
        ptr = int.from_bytes(bytes(c.mem.get((args[i] + po + k) & 0xFFFFFFFF, 0) for k in range(4)), 'big')
        a = (ptr + off) & 0xFFFFFFFF
        for w in range(a & ~3, a + n, 4):
            c.floats.ulp.add(w)
            if t != 'ulp':
                c.floats.tol[w] = t
    for g_, off, n, t in s.get('tol_ptr', ()):
        base = int.from_bytes(bytes(c.mem.get(g_ + k, 0) for k in range(4)), 'big')
        a = (base + off) & 0xFFFFFFFF
        for w in range(a & ~3, a + n, 4):
            c.floats.ulp.add(w)
            c.floats.tol[w] = t
    # text_out: the path results' places (their arguments), for the compare to stop at their zero.
    touts = [args[i] for i in s.get('text_out', ()) if args[i]]
    # dead: [(argument, bytes)]: an object a deleting destructor let go of; what was written into it is not compared
    # (the exe resets its fields before freeing it, ours drops a value), carried with the text_out places as ranges.
    touts += [(args[i], n) for i, n in s.get('dead', ()) if args[i]]
    # skip_mem: [word addresses] the function writes but no code reads (the reviewer's 2026-11-15 ruling, only with the
    # readers checked: the spec names them); left out of the compare on both sides, as dead's ranges.
    # An entry (argument, offset) is that word of the argument's block (a fourth word no reader uses, the readers
    # named in the spec).
    touts += [(((args[x[0]] + x[1]) & 0xFFFFFFFF) if isinstance(x, tuple) else x, 4) for x in s.get('skip_mem', ())
              if not isinstance(x, tuple) or args[x[0]]]
    # skip_answers: {callee: [offsets]}: those words of every block the callee answers (answer_tree / answer_each) left
    # out of the compare, as skip_mem (fourth words no reader uses; the spec names the readers).
    for a_, offs_ in s.get('skip_answers', {}).items():
        blks_ = list(each_all.get(a_, ())) + ([fixed[a_]] if a_ in fixed else [])
        touts += [((b_ + o_) & 0xFFFFFFFF, 4) for b_ in blks_ for o_ in offs_]
    return c.lines, f'{res} | {" ".join(log)} | {runs(changed)}', init, c.floats, touts


def _list_op(g, push, lst, item):
    """list_ops on the guest memory: 0x824E2F80(lst, item) or 0x824E2FC8(lst, item)."""
    rd = lambda a: int.from_bytes(g.read(a & 0xFFFFFFFF, 4), 'big')
    wr = lambda a, v: g.write(a & 0xFFFFFFFF, struct.pack('>I', v & 0xFFFFFFFF))
    try:
        if push:
            head = rd(lst + 4)
            wr(lst + 4, item)
            wr(item + 4, 0)
            wr(item, head)
            wr(head + 4, item) if head else wr(lst + 8, item)
            wr(lst, rd(lst) + 1)
        else:
            nxt, prv = rd(item), rd(item + 4)
            wr(nxt + 4, prv) if nxt else wr(lst + 8, prv)
            wr(prv, nxt) if prv else wr(lst + 4, rd(item))
            wr(lst, rd(lst) - 1)
    except GuestError:
        pass


def _relist(g, from_, to_, item):
    """relist_on's move on the guest memory: 0x824E2FC8(from_, item) then 0x824E2F80(to_, item)."""
    rd = lambda a: int.from_bytes(g.read(a & 0xFFFFFFFF, 4), 'big')
    wr = lambda a, v: g.write(a & 0xFFFFFFFF, struct.pack('>I', v & 0xFFFFFFFF))
    try:
        nxt, prv = rd(item), rd(item + 4)
        wr(nxt + 4, prv) if nxt else wr(from_ + 8, prv)
        wr(prv, nxt) if prv else wr(from_ + 4, rd(item))
        wr(from_, rd(from_) - 1)
        head = rd(to_ + 4)
        wr(to_ + 4, item)
        wr(item + 4, 0)
        wr(item, head)
        wr(head + 4, item) if head else wr(to_ + 8, item)
        wr(to_, rd(to_) + 1)
    except GuestError:
        pass


def text_out_cut(result, init, touts):
    """text_out: a path result is its text and zero: the bytes written past that zero (within the result's 0x400-byte
    block) are dropped from the compare, on each side by where that side's zero is."""
    if not touts:
        return result
    head, sep, tail = result.rpartition(' | ')
    written = parse_runs(tail)
    for at, n in [d for d in touts if isinstance(d, tuple)]:
        for a in [a for a in written if at <= a < at + n]:
            del written[a]
    for at in [d for d in touts if not isinstance(d, tuple)]:
        end = None
        for k in range(0x400):
            a = (at + k) & 0xFFFFFFFF
            if written.get(a, init.get(a, 0)) == 0:
                end = a
                break
        if end is None:
            continue
        for a in [a for a in written if end < a < at + 0x400]:
            del written[a]
    return head + sep + runs(written)


def parse_runs(text):
    out = {}
    for r in text.split():
        a, h = r.split('=')
        for i, b in enumerate(bytes.fromhex(h)):
            out[int(a, 16) + i] = b
    return out


def close(exe, ours, init, image, ulp, tol=None):
    """Whether two results differ only in float words by at most `ulp` units in the last place (vmaddfp: the
    recompiled exe multiplies and adds with two roundings, the console and ours fuse them). `tol` (a spec's own
    rules, for the exe's other known differences) also lets call arguments differ the same way, and with 'denorm'
    a denormal equal to 0 (the exe's flush mode leaking into scalar code) and with 'abs' two words both under it in
    size agree (values that cancel to near 0, where those roundings decide the last bits)."""
    tol = tol or {}
    e, o = exe.split(' | '), ours.split(' | ')
    if len(e) != 3 or len(o) != 3:
        return False
    if e[0] != o[0]:
        isnan = lambda t: re.fullmatch('[0-9a-f]{1,8}', t) and int(t, 16) & 0x7F800000 == 0x7F800000 and int(t, 16) & 0x7FFFFF
        if not (tol.get('nan') and isnan(e[0]) and isnan(o[0])):
            return False

    def fsize(x):
        x &= 0x7FFFFFFF
        return struct.unpack('>f', struct.pack('>I', x))[0]

    def same(a, b):
        if a == b:
            return True
        nan = lambda x: x & 0x7F800000 == 0x7F800000 and x & 0x7FFFFF
        if nan(a) and nan(b):
            # Both NaN: the recompiled exe makes x86's default NaN (sign set), the console and ours PPC's.
            return True
        if tol.get('denorm') and a & 0x7F800000 == 0 and b & 0x7F800000 == 0:
            return True
        if 'abs' in tol and a & 0x7F800000 != 0x7F800000 and b & 0x7F800000 != 0x7F800000                 and fsize(a) < tol['abs'] and fsize(b) < tol['abs']:
            return True
        return not ((a ^ b) & 0x80000000 or a & 0x7F800000 == 0x7F800000 or abs(a - b) > ulp)
    if e[1] != o[1]:
        if not tol:
            return False
        ce, co = e[1].split(' '), o[1].split(' ')
        if len(ce) != len(co):
            return False
        for x, y in zip(ce, co):
            if x == y:
                continue
            (nx, fx), (ny, fy) = x.split('[', 1), y.split('[', 1)
            # The floats, then any vector registers' lanes ({...} each), compared word by word alike.
            mem_words = lambda m: ',' + ','.join(m.group(1)[i:i + 8] for i in range(0, len(m.group(1)), 8)) + ','
            fx, fy = (re.sub(r'[\]{}]', ',', re.sub(r'<([0-9a-f?]*)>', mem_words, s)).split(',') for s in (fx, fy))
            fx, fy = [w for w in fx if w], [w for w in fy if w]
            if nx != ny or len(fx) != len(fy) or '?' in x or '?' in y:
                return False
            if not all(a == b or same(int(a, 16), int(b, 16)) for a, b in zip(fx, fy)):
                return False
    me, mo = parse_runs(e[2]), parse_runs(o[2])

    def byte(m, x):
        if x in m:
            return m[x]
        if x in init:
            return init[x]
        return image[x - IMAGE_BASE] if 0 <= x - IMAGE_BASE < len(image) else 0
    for w in {x & ~3 for x in set(me) | set(mo)}:
        a = int.from_bytes(bytes(byte(me, w + i) for i in range(4)), 'big')
        b = int.from_bytes(bytes(byte(mo, w + i) for i in range(4)), 'big')
        if not same(a, b):
            return False
    return True


def nan_equal(exe, ours, init, image, floats, ret):
    """Whether two results differ only where both are NaN (any payload or sign, bredclan 2026-11-13: "small edge cases
    that don't change the game in any way are fine"): an f1 result, a call's float arguments (its [...] list and vector
    lanes), and memory words that hold floats (`floats`). Everything else, -0.0 included, must match bit for bit."""
    nan = lambda x: x & 0x7F800000 == 0x7F800000 and x & 0x7FFFFF
    hexw = lambda t: int(t, 16) if re.fullmatch('[0-9a-f]{1,8}', t) else None
    e, o = exe.split(' | '), ours.split(' | ')
    if len(e) != 3 or len(o) != 3:
        return False
    if e[0] != o[0]:
        a, b = hexw(e[0]), hexw(o[0])
        if not (ret == 'f1' and a is not None and b is not None and nan(a) and nan(b)):
            return False
    if e[1] != o[1]:
        ce, co = e[1].split(' '), o[1].split(' ')
        if len(ce) != len(co):
            return False
        for x, y in zip(ce, co):
            if x == y:
                continue
            if '[' not in x or '[' not in y or '?' in x or '?' in y:
                return False
            (nx, fx), (ny, fy) = x.split('[', 1), y.split('[', 1)
            mem_words = lambda m: ',' + ','.join(m.group(1)[i:i + 8] for i in range(0, len(m.group(1)), 8)) + ','
            fx, fy = (re.sub(r'[\]{}]', ',', re.sub(r'<([0-9a-f?]*)>', mem_words, t)).split(',') for t in (fx, fy))
            fx, fy = [w for w in fx if w], [w for w in fy if w]
            if nx != ny or len(fx) != len(fy):
                return False
            for a, b in zip(fx, fy):
                if a != b and not (hexw(a) is not None and hexw(b) is not None and nan(hexw(a)) and nan(hexw(b))):
                    return False
    me, mo = parse_runs(e[2]), parse_runs(o[2])

    def byte(m, x):
        if x in m:
            return m[x]
        if x in init:
            return init[x]
        return image[x - IMAGE_BASE] if 0 <= x - IMAGE_BASE < len(image) else 0
    for x in {x for x in set(me) | set(mo) if me.get(x) != mo.get(x)}:
        w = x & ~3
        if w not in floats:
            return False
        a = int.from_bytes(bytes(byte(me, w + i) for i in range(4)), 'big')
        b = int.from_bytes(bytes(byte(mo, w + i) for i in range(4)), 'big')
        if a != b and not (nan(a) and nan(b)):
            return False
    return True


# tol_out / tol_mem: the largest error a run's tolerated words had, and the largest tolerance used.
TOL_SEEN = {}
# ulp_words / word_bound: the largest error, as a share of its key, of the words they tolerated in a run.
WORDS_SEEN = {}

# ulp_flush on shown bytes: the words the last ulp_scoped call accepted as a denormal against a zero.
FLUSH_SEEN = [0]


def shown_flush(tx, ty):
    """Whether two calls' shown-byte tails (after their float list) differ only in words where one side is a denormal
    and the other a zero of either sign (ulp_flush); counts those words in FLUSH_SEEN."""
    if re.sub(r'<[0-9a-f?]*>', '<>', tx) != re.sub(r'<[0-9a-f?]*>', '<>', ty):
        return False
    bx, by = re.findall(r'<([0-9a-f?]*)>', tx), re.findall(r'<([0-9a-f?]*)>', ty)
    n = 0
    for x, y in zip(bx, by):
        if x == y:
            continue
        if len(x) != len(y) or len(x) % 8 or '?' in x or '?' in y:
            return False
        for k in range(0, len(x), 8):
            a, b = int(x[k:k + 8], 16), int(y[k:k + 8], 16)
            if a == b:
                continue
            zero = lambda w: w & 0x7FFFFFFF == 0
            denormal = lambda w: w & 0x7F800000 == 0 and w & 0x7FFFFF != 0
            if not ((denormal(a) and zero(b)) or (zero(a) and denormal(b))):
                return False
            n += 1
    FLUSH_SEEN[0] += n
    return True


def tol_near(a, b, t, floats):
    """Whether two float words agree within a tol_out / tol_mem tolerance (both NaN agree; an infinity only with
    itself)."""
    nan = lambda x: x & 0x7F800000 == 0x7F800000 and x & 0x7FFFFF
    if a == b or (nan(a) and nan(b)):
        return True
    fa, fb = bitsf32(a), bitsf32(b)
    if not (math.isfinite(fa) and math.isfinite(fb)):
        return False
    if t == 'coord':
        sc = floats.scale
        t = max(floats.tol_floor, 8 * 2.0 ** (math.frexp(sc)[1] - 24) if sc else 0.0)
    # tol_ptr / tol_fn / tol_argptr's kinds: inf leaves the word out (a vector lane nothing reads); 'd' a plane's
    # distance, max(1e-3, 8 ulp of the console's value).
    if t == float('inf'):
        return True
    if t == 'd':
        t = max(1e-3, 8 * 2.0 ** (max(math.frexp(abs(fa))[1] - 1, -126) - 23) if fa else 1e-3)
    e = abs(fa - fb)
    if e > t:
        TOL_SEEN['beyond'] = max(TOL_SEEN.get('beyond', 0.0), e)
        return False
    if e > TOL_SEEN.get('err', -1.0):
        TOL_SEEN['err'], TOL_SEEN['at_tol'] = e, t
    TOL_SEEN['used'] = True
    return True


def ulp_scoped(exe, ours, init, image, floats, callees, n, rel=None, flush=False, terms=None, terms_n=4, shown_words=None, absolute=None, scaled=None, words=None):
    """Whether two results differ only by at most `n` ulp in the floats a spec's ulp_floats (`callees`: {callee: [float
    positions]}) and ulp_mem / ulp_out (`floats.ulp`) name, or where both are NaN; and the largest difference (0 when
    they do not match). The rest must match as nan_equal compares it."""
    nan = lambda x: x & 0x7F800000 == 0x7F800000 and x & 0x7FFFFF
    hexw = lambda t: int(t, 16) if re.fullmatch('[0-9a-f]{1,8}', t) else None
    f32 = lambda x: struct.unpack('>f', struct.pack('>I', x))[0]
    worst = 0
    rel_worst = 0.0
    rel_at = None   # the worst tolerated place: (difference, the exe's floats, ours)
    rel = rel or {}
    rel_tol, rel_floor = rel.get('tol', 1e-4), rel.get('floor', 1e-3)
    terms = terms or {}

    def word0(x):
        b = bytes(init.get(x + i, image[x + i - IMAGE_BASE] if 0 <= x + i - IMAGE_BASE < len(image) else 0) for i in range(4))
        return int.from_bytes(b, 'big')
    bounds = {}

    def near_term(a, b, big):
        # Within terms_n ulp of the largest term (big: its magnitude as a float).
        nonlocal worst
        if nan(a) or nan(b) or not math.isfinite(big):
            return False
        fa, fb = (struct.unpack('>f', x.to_bytes(4, 'big'))[0] for x in (a, b))
        unit = 2.0 ** (max(math.frexp(big)[1] if big else -125, -125) - 24)
        d = abs(fa - fb) / unit
        if d > terms_n:
            return False
        worst = max(worst, math.ceil(d))
        return True

    tols = getattr(floats, 'tol', {})

    def near(a, b, w=None):
        nonlocal worst
        if a == b or (nan(a) and nan(b)):
            return True
        # ulp_flush: as far apart as the console's denormal flushing can move a sum.
        if flush and not nan(a) and not nan(b):
            fa, fb = (struct.unpack('>f', x.to_bytes(4, 'big'))[0] for x in (a, b))
            if abs(fa - fb) <= 2.0 ** -124:
                return True
        if (a ^ b) & 0x80000000 or nan(a) or nan(b) or abs(a - b) > n:
            return False
        if absolute is not None:
            fa, fb = (struct.unpack('>f', x.to_bytes(4, 'big'))[0] for x in (a, b))
            if abs(fa - fb) > absolute:
                return False
        worst = max(worst, abs(a - b))
        return True
    scaled = scaled or {}
    scaled_worst = 0.0
    scaled_tol = None
    scaled_big = 0.0
    if scaled:
        # The tolerance: scaled_n ulp of the largest finite input coordinate, at least scaled_floor.
        ins = []
        for a, size in scaled.get('mem', ()):
            ins += [a + 4 * k for k in range(size // 4)]
        for i, off, size in scaled.get('arg', ()):
            base = floats.args[i] if i < len(floats.args) else 0
            ins += [(base + off + 4 * k) & 0xFFFFFFFF for k in range(size // 4)]
        vals = [abs(f32(word0(a))) for a in ins]
        big = max([v for v in vals if math.isfinite(v)] + [0.0])
        unit = 2.0 ** (max(math.frexp(big)[1] if big else -125, -125) - 24)
        scaled_tol = max(scaled.get('n', 8) * unit, scaled.get('floor', 1e-5))
        scaled_big = big

    def near_scaled(a, b, tol=None):
        # Both finite floats within the case's scaled tolerance, or `tol` (a rel_mem place's) (two NaNs agree).
        nonlocal scaled_worst
        if a == b or (nan(a) and nan(b)):
            return True
        tol = scaled_tol if tol is None else tol
        if tol is None or nan(a) or nan(b):
            return False
        fa, fb = f32(a), f32(b)
        if not (math.isfinite(fa) and math.isfinite(fb)):
            return False
        d = abs(fa - fb)
        if d > tol:
            return False
        scaled_worst = max(scaled_worst, d / tol)
        return True
    e, o = exe.split(' | '), ours.split(' | ')
    # shown_bound: a spec callable `shown_bound(end, init, args)` giving {the exe's word: largest error}: a logged
    # call's shown word (show_mem) that is one of those words in the exe may differ from it by that much (a point a
    # stub is handed, made of words the memory compare keys too).
    shown_of = None

    def shown_ok(a_, b_):
        nonlocal shown_of
        if not (words and words.get('shown')):
            return False
        if shown_of is None:
            me_ = parse_runs(e[2]) if len(e) > 2 else {}
            ef_ = lambda at: f32(int.from_bytes(bytes(me_.get(at + i, init.get(at + i, image[at + i - IMAGE_BASE] if 0 <= at + i - IMAGE_BASE < len(image) else 0))
                                                      for i in range(4)), 'big'))
            shown_of = words['shown'](ef_, lambda at: f32(word0(at)), floats.args)
        ha_, hb_ = int(a_, 16), int(b_, 16)
        t_ = shown_of.get(ha_)
        if t_ is None:
            return False
        fa_, fb_ = f32(ha_), f32(hb_)
        if not (math.isfinite(fa_) and math.isfinite(fb_) and t_ > 0 and abs(fa_ - fb_) <= t_):
            if os.environ.get('RR_WORDS_WHY'):
                print(f'    shown_bound miss: exe {fa_!r} ours {fb_!r} (error {abs(fa_ - fb_):.3g}, bound {t_:.3g})')
            return False
        WORDS_SEEN['shown'] = max(WORDS_SEEN.get('shown', 0.0), abs(fa_ - fb_) / t_)
        return True
    if len(e) != 3 or len(o) != 3:
        return False, 0
    # scaled_show: {callee: [handle addresses]}: a call's words are derived only when its first logged integer (its r3,
    # a global's handle) is the word at one of those addresses as the exe left them (empty: every call to it).
    end_ = parse_runs(e[2])

    def word_end(a):
        return int.from_bytes(bytes(end_.get(a + i, init.get(a + i, image[a + i - IMAGE_BASE]
                                                       if 0 <= a + i - IMAGE_BASE < len(image) else 0)) for i in range(4)), 'big')

    def scaled_target(nx, handles):
        if not handles:
            return True
        inner = nx.split('(', 1)[1].split(')', 1)[0] if '(' in nx else ''
        first = hexw(inner.split(',')[0]) if inner else None
        return first is not None and first in {word_end(h) for h in handles}
    if e[0] != o[0]:
        ha, hb = hexw(e[0]), hexw(o[0])
        if not (scaled.get('ret') and ha is not None and hb is not None and near_scaled(ha, hb)):
            return False, 0
    if e[1] != o[1]:
        ce, co = e[1].split(' '), o[1].split(' ')
        if len(ce) != len(co):
            return False, 0
        for call_no, (x, y) in enumerate(zip(ce, co)):
            if x == y:
                continue
            if '[' not in x or '[' not in y or '?' in x or '?' in y:
                return False, 0
            (nx, fx), (ny, fy) = x.split('[', 1), y.split('[', 1)
            # (A scaled call's shown bytes sit after its float list, so it is taken before the shown-bytes test.)
            scaled_call = (nx == ny and int(nx.split('(', 1)[0], 16) in scaled.get('show', {})
                           and scaled_target(nx, scaled['show'][int(nx.split('(', 1)[0], 16)]))
            if nx != ny:
                return False, 0
            if scaled_call:
                # Every float word the call logs (its show_mem bytes as words, its float arguments) within the scaled
                # tolerance; the call itself and its integer arguments match exactly (checked above).
                words_ = lambda m: ',' + ','.join(m.group(1)[i:i + 8] for i in range(0, len(m.group(1)), 8)) + ','
                wx, wy = (re.sub(r'[\]{}]', ',', re.sub(r'<([0-9a-f?]*)>', words_, t)).split(',') for t in (fx, fy))
                wx, wy = [w for w in wx if w], [w for w in wy if w]
                if len(wx) != len(wy):
                    return False, 0
                for a, b in zip(wx, wy):
                    if a == b:
                        continue
                    ha, hb = hexw(a), hexw(b)
                    if ha is None or hb is None or not near_scaled(ha, hb):
                        return False, 0
                continue
            sx, sy = fx.split(']', 1)[1:], fy.split(']', 1)[1:]
            if sx != sy:
                # ulp_shown: the shown memory may differ only in the words named for this call.
                bx, by = (t[0].strip('<>') if t else '' for t in (sx, sy))
                named = (shown_words or {}).get(call_no, ())
                if len(bx) != len(by) or not all(bx[j:j + 8] == by[j:j + 8] or (j // 8 in named and near(int(bx[j:j + 8], 16), int(by[j:j + 8], 16)))
                                                 or (len(bx[j:j + 8]) == 8 and shown_ok(bx[j:j + 8], by[j:j + 8]))
                                                 for j in range(0, len(bx), 8)):
                    # ulp_flush: shown words that are a denormal against a zero still match (shown_flush).
                    if not (flush and ']' in fx and ']' in fy and shown_flush(fx.split(']', 1)[1], fy.split(']', 1)[1])):
                        return False, 0
            callee = int(nx.split('(', 1)[0], 16)
            fx, fy = fx.split(']', 1)[0].split(','), fy.split(']', 1)[0].split(',')
            if len(fx) != len(fy):
                return False, 0
            place = rel.get('floats', {}).get(callee, ())
            size = max([abs(f32(hexw(fx[k]))) for k in place if k < len(fx) and hexw(fx[k]) is not None] + [rel_floor])
            for k, (a, b) in enumerate(zip(fx, fy)):
                if a == b:
                    continue
                ha, hb = hexw(a), hexw(b)
                if ha is None or hb is None:
                    return False, 0
                if nan(ha) and nan(hb):
                    continue
                if k in place and not nan(ha) and not nan(hb):
                    d = abs(f32(ha) - f32(hb)) / size
                    if d <= rel_tol:
                        if d > rel_worst:
                            rel_worst = d
                            rel_at = (d, [f32(hexw(fx[j])) for j in place], [f32(hexw(fy[j])) for j in place])
                        continue
                    return False, 0
                if k in callees.get(callee, ()) and near(ha, hb):
                    continue
                if callee in terms and k in terms[callee][1]:
                    if callee not in bounds:
                        bounds[callee] = terms[callee][0](word0, floats.args)
                    if near_term(ha, hb, bounds[callee][k]):
                        continue
                return False, 0
    me, mo = parse_runs(e[2]), parse_runs(o[2])

    def byte(m, x):
        if x in m:
            return m[x]
        if x in init:
            return init[x]
        return image[x - IMAGE_BASE] if 0 <= x - IMAGE_BASE < len(image) else 0
    # scaled_out: its words; rel_mem: each word's place (the range it is in).
    out_words = {a + 4 * k for a, size in scaled.get('out', ()) for k in range(size // 4)}
    place_of = {a + 4 * k: (a, size) for a, size in scaled.get('rel', ()) for k in range(size // 4)}
    # scaled_div: each word's pre-normalisation length, from the spec's divisor on the exe's final memory.
    div_of = {a + 4 * k: (fn_, k) for a, size, fn_ in scaled.get('div', ()) for k in range(size // 4)}

    def end_f(at):
        return f32(int.from_bytes(bytes(byte(me, at + i) for i in range(4)), 'big'))

    def init_f(at):
        return f32(word0(at))

    def div_tol(fn_, k):
        length = fn_(end_f, init_f, floats.args, k)
        if scaled_tol is None:
            return None
        if not (length and math.isfinite(length) and length > 0):
            return scaled_tol
        return scaled_tol * max(1.0, scaled_big / length)

    def place_tol(at, size):
        lanes = [abs(f32(int.from_bytes(bytes(byte(me, at + 4 * k + i) for i in range(4)), 'big'))) for k in range(size // 4)]
        lanes = [v for v in lanes if math.isfinite(v)]
        return scaled.get('rel_tol', 1e-4) * max(lanes + [scaled.get('rel_floor', 10.0)])
    # ulp_words / word_bound: the words' own keys (see the note at the top); WORDS_SEEN keeps the largest share.
    words = words or {}
    ulp_of = {a + 4 * k: n_ for a, size, n_ in words.get('ulp', ()) for k in range(size // 4)}
    bound_of = None

    def ordered(x):
        return x if x < 0x80000000 else 0x80000000 - x
    # skip_words: a spec callable `skip_words(end, init, args)` giving word addresses left out of the compare (fourth
    # words of objects found by walking the case's memory, with their readers named in the spec, as skip_mem).
    skip_of = None
    for x in sorted({x for x in set(me) | set(mo) if me.get(x) != mo.get(x)}):
        w = x & ~3
        a = int.from_bytes(bytes(byte(me, w + i) for i in range(4)), 'big')
        b = int.from_bytes(bytes(byte(mo, w + i) for i in range(4)), 'big')
        if a == b:
            continue
        if words.get('skip') and skip_of is None:
            skip_of = set(words['skip'](end_f, init_f, floats.args))
        if skip_of and w in skip_of:
            continue
        if words.get('bound') and bound_of is None:
            bound_of = words['bound'](end_f, init_f, floats.args)
        if w in ulp_of:
            d = abs(ordered(a) - ordered(b))
            if nan(a) or nan(b) or d > ulp_of[w]:
                if os.environ.get('RR_WORDS_WHY'):
                    print(f'    ulp_words miss: {w:08x} exe {a:08x} ours {b:08x} ({d} ulp, key {ulp_of[w]})')
                return False, 0
            WORDS_SEEN['ulp'] = max(WORDS_SEEN.get('ulp', 0.0), d / ulp_of[w])
        elif bound_of and w in bound_of:
            fa, fb, t_ = f32(a), f32(b), bound_of[w]
            if not (math.isfinite(fa) and math.isfinite(fb) and t_ > 0 and abs(fa - fb) <= t_):
                if os.environ.get('RR_WORDS_WHY'):
                    print(f'    word_bound miss: {w:08x} exe {fa!r} ours {fb!r} (error {abs(fa - fb):.3g}, bound {t_:.3g})')
                return False, 0
            WORDS_SEEN['bound'] = max(WORDS_SEEN.get('bound', 0.0), abs(fa - fb) / t_)
        elif w in getattr(floats, 'tol', {}):
            if not tol_near(a, b, floats.tol[w], floats):
                return False, 0
        elif w in getattr(floats, 'ulp', ()):
            if not near(a, b):
                return False, 0
        elif w in out_words:
            if not near_scaled(a, b):
                return False, 0
        elif w in div_of:
            if not near_scaled(a, b, div_tol(*div_of[w])):
                return False, 0
        elif w in place_of:
            if not near_scaled(a, b, place_tol(*place_of[w])):
                return False, 0
        elif not (w in floats and nan(a) and nan(b)):
            if words and os.environ.get('RR_WORDS_WHY'):
                print(f'    unkeyed word differs: {w:08x} exe {a:08x} ours {b:08x}')
            return False, 0
    return True, (worst, rel_worst, rel_at, scaled_worst)


def shown(ni):
    """How the runner is told which integer registers a call's log shows: a count from r3, or `r.r` a list."""
    return '.'.join(str(r) for r in ni) + '.' if isinstance(ni, tuple) else str(ni)


def runs(changed):
    out, last, cur = [], None, None
    for a in sorted(changed):
        if last is not None and a == last + 1:
            cur[1].append(changed[a])
        else:
            cur = [a, [changed[a]]]
            out.append(cur)
        last = a
    return ' '.join(f'{a:x}={bytes(b).hex()}' for a, b in out)


def main():
    want_fns = [int(a, 16) for a in sys.argv[1:]] or sorted(SPECS)
    if PPC and len(want_fns) == 1 and SPECS.get(want_fns[0], {}).get('default_nan'):
        # default_nan=True: this function's check takes ppcrun's plain float ops with the default NaN (ppcrun.DEFAULT_NAN).
        import ppcrun
        ppcrun.DEFAULT_NAN = True
    import estkey  # noqa: F401  (est_sites; imported here so the cache key covers it)
    if PPC and len(want_fns) == 1 and SPECS.get(want_fns[0], {}).get('vmx_console'):
        # vmx_console=True: the vector unit's lanes as the console rounds them (vmxpatch.console: vmsum3fp128 summed
        # x + z, then y, and its rsqrte table), as renderready's dot3 takes them.
        import vmxpatch
        vmxpatch.console()
    if len(want_fns) > 1:
        # One process per function, with a time limit: random memory can give the exe a list that never ends. The
        # limit is RR_FN_TIMEOUT (default 600 s), or, once a few functions have passed, 10 x the median pass so far
        # (at least RR_FN_MIN, default 30 s; the first run also builds the runner), whichever is smaller. Each function's
        # output is kept to its first 64 KB (a stalled check can print without end) and it is killed when it runs over.
        # RR_JOBS=<n> (default 1): up to n of these processes at once. Each function's run is the same process with the
        # same cases as one at a time, so its result is too; only the wall time changes. The lines still come out in
        # the order the functions were given, each as soon as it and the ones before it are done.
        import time
        import threading
        failed = 0
        limit = int(os.environ.get('RR_FN_TIMEOUT', 600))
        floor = int(os.environ.get('RR_FN_MIN', 30))
        jobs = max(1, int(os.environ.get('RR_JOBS') or 1))
        passes = []

        def start(fn):
            cap = min(limit, max(floor, 10 * sorted(passes)[len(passes) // 2])) if len(passes) >= 3 else limit
            p = subprocess.Popen([sys.executable, '-u', os.path.abspath(__file__), f'{fn:08X}'],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
            out = bytearray()

            def pump():
                for chunk in iter(lambda: p.stdout.read(4096), b''):
                    if len(out) < 65536:
                        out.extend(chunk[:65536 - len(out)])
            th = threading.Thread(target=pump, daemon=True)
            th.start()
            return {'fn': fn, 'p': p, 'out': out, 'th': th, 't0': time.monotonic(), 'cap': cap, 'timed_out': False}

        def stop(r):
            # the whole group: the function's process and the renderready_cases it started, which otherwise
            # runs on alone after its parent is gone (one did, eating 70 GB on the Mac, 2026-11-09)
            p = r['p']
            r['timed_out'] = True
            if hasattr(os, 'killpg'):
                try:
                    os.killpg(p.pid, 9)
                except ProcessLookupError:
                    pass
            p.kill()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass

        def report(r):
            # its lines, as one at a time gives them; 1 when it failed
            fn, p = r['fn'], r['p']
            r['th'].join(timeout=5)
            text = r['out'].decode('utf-8', 'replace')
            timed_out = r['timed_out']
            if timed_out and re.search(rf'^{fn:08X}: \d+/\d+ cases match', text, re.M):
                # It finished its cases but hung on the way out: keep its result.
                timed_out = False
                p.returncode = 0 if re.search(rf'^{fn:08X}: (\d+)/\1 cases match', text, re.M) and \
                    not re.search(rf'^{fn:08X}: 0/0 |; short: ', text, re.M) else 1
            if timed_out:
                sys.stdout.write(text if len(text) < 2000 else text[:2000] + '\n')
                print(f'{fn:08X}: timed out after {r["cap"]:.0f} s', flush=True)
                return 1
            lines = text.rstrip('\n').split('\n')
            if lines and lines[-1].startswith(f'{fn:08X}:'):
                lines[-1] += f' in {r["dt"]:.1f} s'
            print('\n'.join(lines), flush=True)
            if p.returncode == 0:
                passes.append(r['dt'])
            return int(p.returncode != 0)

        todo, running, done, nxt = list(enumerate(want_fns)), [], {}, 0
        while todo or running:
            while todo and len(running) < jobs:
                i, fn = todo.pop(0)
                running.append(start(fn))
                running[-1]['i'] = i
            if jobs == 1:
                # one at a time: wait on it, as before
                r = running[0]
                try:
                    r['p'].wait(timeout=r['cap'])
                except subprocess.TimeoutExpired:
                    stop(r)
                finished = [r]
            else:
                time.sleep(0.2)
                finished = []
                for r in running:
                    if r['p'].poll() is None and time.monotonic() - r['t0'] > r['cap']:
                        stop(r)
                    if r['p'].poll() is not None or r['timed_out']:
                        finished.append(r)
            for r in finished:
                r['dt'] = time.monotonic() - r['t0']
                running.remove(r)
                done[r['i']] = r
            while nxt in done:   # the given order: each as soon as it and the ones before it are done
                failed += report(done.pop(nxt))
                nxt += 1
        sys.exit(1 if failed else 0)
    g = Guest(None if PPC else os.path.join(home, 'tu8guest.dll'), IMAGE)
    image = open(IMAGE, 'rb').read()
    n = int(os.environ.get('RR_CASES', 2000))
    root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', 'rust'))
    failed = 0
    pcr = g.read(0x7FFF0000, 0x100)   # specs may seed the thread's PCR (r13): put it back for each function
    # RR_SEEDS=11-26 (or 11,12,...): every seed in this one process, one result line each, as separate RR_SEED runs give
    # (each seed's case stream is its own; only the start-up is shared). Lines then end in `[seed S]`.
    seeds_ = os.environ.get('RR_SEEDS')
    seeds_ = ([x for r in seeds_.split(',') for x in range(int(r.split('-')[0]), int(r.split('-')[-1]) + 1)]
              if seeds_ else [int(os.environ.get('RR_SEED', 1))])
    missed_ = set()     # RR_FAILFAST: the functions that already missed in an earlier seed
    for seed_, fn in [(s_, f_) for s_ in seeds_ for f_ in want_fns]:
        if fn in missed_:
            continue
        tag_ = f' [seed {seed_}]' if os.environ.get('RR_SEEDS') else ''
        g.write(0x7FFF0000, pcr)
        rng = random.Random(seed_ * 0x10000 + (fn & 0xFFFF))
        # max_insns (spec): the row's own cap on the exe's instructions a case (RR_MAX_INSNS still wins; 3M without).
        if hasattr(g, 'max_insns'):
            g.max_insns = int(os.environ.get('RR_MAX_INSNS') or SPECS[fn].get('max_insns', 3_000_000))
        # case_secs (spec): the row's own wall-clock limit on a case (RR_CASE_SECS still wins; 5 s without).
        global CASE_SECS
        CASE_SECS = max(1, int(os.environ.get('RR_CASE_SECS') or SPECS[fn].get('case_secs', 5)))
        # One thrown-away run of the first case: Python's first pass through a `p + q` gives the second operand's NaN and
        # every later pass the first's (the site specialises), so a cold site reports a miss that isn't the port's.
        # The same for the vector unit's multiply-add, which that first case need not reach (0x829AE188's case 6).
        if PPC:
            import vmxpatch
            for _ in range(200):
                vmxpatch.fma(1.0, 1.0, 1.0)
        import pickle
        cpath = cache_path(fn, seed_, SPECS[fn].get('cases', n),
                           os.environ.get('RR_PLANT_EVERY') or SPECS[fn].get('plant_every', 10), image)
        cached = None
        if cpath and os.path.exists(cpath):
            try:
                import lzma
                cached = pickle.loads(lzma.decompress(open(cpath, 'rb').read()))
            except Exception:
                cached = None
        if cached is None:
            _warm = random.Random()
            _warm.setstate(rng.getstate())
            g.reset()
            topup_cov(True)
            run(g, image, fn, STACK_TOP, _warm)
            topup_cov(False)
            g.write(0x7FFF0000, pcr)
        lines, want, dropped, inits, floats, touts = [], [], 0, [], [], []
        est_ = bool(SPECS[fn].get('est_sites'))
        want_p, seen_c, seen_p = [], [], []
        # plants: spec overrides for planted cases (a path the random cases reach rarely), every `plant_every`-th case
        # (default 10) taking the next one in turn.
        base = SPECS[fn]
        # RR_STATES=<folder>: each kept case's random state saved (<fn>_<seed>.pkl: kept index -> case number, state), so
        # RR_REPLAY=<file>:<kept index> runs that one case again alone, on the same inputs.
        import pickle
        states, ks = {}, range(base.get('cases', n))
        if os.environ.get('RR_REPLAY'):
            _f, _i = os.environ['RR_REPLAY'].rsplit(':', 1)
            _k, _st = pickle.load(open(_f, 'rb'))[int(_i)]
            rng.setstate(_st)
            ks = [_k]
        target_n = len(ks)
        all_faulted_ = failfast_ = 0    # cases drawn when every one faulted; RR_FAILFAST stopped it
        if cached is not None:
            if est_:
                *cached, want_p, seen_c, seen_p = cached
            lines, want, dropped, inits, floats, touts, _drops, all_faulted_ = cached
            DROPS.update(_drops)
            ks = []
        # RR_CHUNK (500 by default): the cases made, run and compared this many at a time, only the counts kept, so a
        # run's memory stays that of one chunk however many cases it has (the random stream goes on across chunks:
        # the same cases as one batch). Specs with their own `chunk` (huge per-case memory) stay uncached across chunks.
        import collections
        ks = list(ks)
        # chunk (spec): a smaller chunk for a function whose cases are large (0x821FED08: ~11 MB a case).
        step_ = max(1, int(os.environ.get('RR_CHUNK') or SPECS[fn].get('chunk', 500)))
        parts_ = [ks[i:i + step_] for i in range(0, len(ks), step_)] or [[]]
        if SPECS[fn].get('chunk') and len(parts_) > 1:
            cpath = None
        acc_ = ([], [], [], [], [], [], [], []) if cpath and cached is None else None
        acc_bytes_ = 0
        n_ok = n_all = n_calls = n_shown = 0
        hangs_ = []     # the cases (their numbers) that ran over RR_CASE_SECS, the exe's or ours
        cov_ = collections.Counter()
        broke_ = stop_ = False
        for ci_, part_ in enumerate(parts_):
            if stop_:
                break
            if ci_:
                lines, want, inits, floats, touts = [], [], [], [], []
                want_p, seen_c, seen_p = [], [], []
            for k in part_:
                every = int(os.environ.get('RR_PLANT_EVERY') or base.get('plant_every', 10))
                if base.get('plants') and k % every == every - 1:
                    SPECS[fn] = {**base, **base['plants'][(k // every) % len(base['plants'])]}
                st = rng.getstate()
                g.reset()
                sc_ = []
                if est_:
                    EST[:] = ['c', sc_]
                hung0_ = DROPS.get('Hung', 0)
                r = run(g, image, fn, STACK_TOP, rng)
                if DROPS.get('Hung', 0) > hung0_:
                    hangs_.append(k)
                    print(f'HANG {fn:08X} case {k}: the exe still ran after RR_CASE_SECS ({CASE_SECS} s){tag_}', flush=True)
                if est_ and r is not None:
                    # The plain run: the same case from the same random state, its sites' results plain.
                    after_, sp1_ = rng.getstate(), []
                    rng.setstate(st)
                    g.reset()
                    EST[:] = ['p', sp1_]
                    try:
                        rp_ = run(g, image, fn, STACK_TOP, rng)
                    finally:
                        EST[:] = [None, None]
                    rng.setstate(after_)
                    # A plain run that drew memory the console's did not (a flip onto a path the case never seeded
                    # for ours) is not used: None, so only the console's answer matches.
                    same_ = rp_ is not None and getattr(rp_[2], 'pages', None) == getattr(r[2], 'pages', None)
                    want_p.append(rp_[1] if same_ else None)
                    seen_c.append(sc_)
                    seen_p.append(sp1_)
                EST[:] = [None, None]
                SPECS[fn] = base
                topup_cov(r is not None)
                if r is None:
                    dropped += not (hangs_ and hangs_[-1] == k)
                    continue
                states[n_all + len(want)] = (k, st)
                lines += r[0]
                want.append(r[1])
                if os.environ.get('RR_SHOW') and n_all + len(want) <= int(os.environ['RR_SHOW']):
                    print('  exe:', r[1][:600], file=sys.stderr)
                inits.append(r[2])
                floats.append(r[3])
                touts.append(r[4])
                # RR_STOP_KEPT=<n>: stop once n cases are kept (with RR_STATES, to replay the last of them).
                if (os.environ.get('RR_STOP_KEPT') and n_all + len(want) >= int(os.environ['RR_STOP_KEPT'])
                        or TOPUP and n_all + len(want) >= target_n):
                    stop_ = True
                    break
            if acc_ is not None and not hangs_:
                acc_bytes_ += sum(len(init_.pages) * 8192 for init_ in inits) + sum(len(l_) for l_ in lines)
                if acc_bytes_ > 512 << 20:
                    acc_ = cpath = None
                else:
                    acc_[0].extend(lines); acc_[1].extend(want); acc_[2].extend(inits)
                    acc_[3].extend(floats); acc_[4].extend(touts)
                    if est_:
                        acc_[5].extend(want_p); acc_[6].extend(seen_c); acc_[7].extend(seen_p)
            if cached is not None and all_faulted_:
                break
            if TOPUP and ci_ == 0 and part_ and not n_all and not want:
                # RR_TOPUP and every case of the first chunk faulted: stop (see TOPUP above), without running ours on none.
                all_faulted_ = len(part_)
                stop_ = True
                break
            if os.environ.get('RR_COV'):
                # RR_COV=1: how many compared cases reach each callee (a check that never gets there proves little).
                cov_.update(a for w in want for a in set(re.findall(r'([0-9a-f]{6,8})\(', w)))
            if os.environ.get('RR_DUMP'):
                open(os.environ['RR_DUMP'], 'a' if n_all else 'w').write('\n'.join(lines) + '\n')
            if os.environ.get('RR_DUMP_SEEDED'):
                # RR_DUMP_SEEDED=<file>: every case in full (the lines ours is sent, the exe's answer, the seeded memory
                # by 4 KB page: its mask and bytes), to prove a harness change leaves the cases as they were.
                with open(os.environ['RR_DUMP_SEEDED'], 'a' if ci_ else 'w') as f_:
                    f_.write('\n'.join(lines) + '\n')
                    for w_, i_ in zip(want, inits):
                        f_.write(f'want {w_}\n' + ''.join(f'seed {p_:x} {m_.hex()} {d_.hex()}\n' for p_, (d_, m_) in sorted(i_.pages.items())))
            # exe_math: ours built with the recompiled exe's arithmetic (feature exe-math), for the misses that come from it.
            feat = ['--features', 'gta4-data/exe-math'] if SPECS[fn].get('exe_math') else []
            # RR_RUNNER: an already built renderready_cases to run (no cargo per function, and rust/ can change during a run).
            runner = [os.environ['RR_RUNNER']] if os.environ.get('RR_RUNNER') and not feat else ['cargo', 'run', '-q', '--release', '-p', 'gta4-data', '--example', 'renderready_cases'] + feat
            # nm: a port in gta4-nm, run by gta4-nm's renderready_nm (the same runner with its arms first; RR_RUNNER_NM
            # an already built one).
            if SPECS[fn].get('nm'):
                runner = [os.environ['RR_RUNNER_NM']] if os.environ.get('RR_RUNNER_NM') else ['cargo', 'run', '-q', '--release', '-p', 'gta4-nm', '--example', 'renderready_nm'] + feat
            base_ = n_all
            ours_hung_ = []
            out, got = run_cases(runner, root, lines, f'{fn:08X}', lambda i: states.get(base_ + i, (base_ + i,))[0], ours_hung_)
            hangs_ += [states.get(base_ + i, (base_ + i,))[0] for i in ours_hung_]
            if out.returncode:
                print(out.stderr[-2000:])
                failed += 1
                broke_ = True
                break
            if SPECS[fn].get('text_out') or SPECS[fn].get('dead') or SPECS[fn].get('skip_mem') or SPECS[fn].get('skip_answers'):
                want_p = [None if w is None else text_out_cut(w, inits[i], touts[i]) for i, w in enumerate(want_p)]
                want = [text_out_cut(w, inits[i], touts[i]) for i, w in enumerate(want)]
                got = [text_out_cut(w, inits[i], touts[i]) if i < len(touts) else w for i, w in enumerate(got)]
            ulp = SPECS[fn].get('ulp', 0)
            tol = SPECS[fn].get('tol')
            if os.environ.get('RR_EXACT'):
                # RR_EXACT=1: every output compared exactly, the spec's ulp / tol ignored.
                ulp, tol = 0, None
            if os.environ.get('RR_NANEQ'):
                # RR_NANEQ=1: any two NaNs agree (results, call arguments, memory words), to sort the misses that are only
                # a NaN's sign or payload from the rest.
                ulp, tol = 0, {'nan': True}
            # short_ok: {callees}: printf-likes; ours passes the registers its format takes, the rest of the exe's are stale.
            if SPECS[fn].get('short_ok'):
                want = [trim_stale(e, r, SPECS[fn]['short_ok']) for e, r in zip(want, got)] + want[len(got):]
            # queries: [callees] that only answer a question that cannot change during the call (the display's shape): how
            # many times each is asked is not compared, so their calls are taken out of both sides' logs (answer them by
            # answer_tree or fixed, so the other answers do not move).
            if SPECS[fn].get('queries'):
                qpat = re.compile(r'(?:^| )(?:' + '|'.join(f'{a:x}' for a in SPECS[fn]['queries']) + r')\([^)]*\)\[[^\]]*\](?:<[^>]*>)?')
                strip = lambda t: ' | '.join(qpat.sub('', p_).strip() if k_ == 1 else p_ for k_, p_ in enumerate(t.split(' | ')))
                want, got = [strip(t) for t in want], [strip(t) for t in got]
                want_p = [None if t is None else strip(t) for t in want_p]
            if est_:
                # est_sites: the estimate key (estkey.text_match), each case against the console's and the plain run's.
                nk_, nf_, st_ = 0, 0, {}
                for i in range(min(len(want), len(got))):
                    if i >= len(want_p) or want_p[i] is None:
                        continue
                    init_ = inits[i]
                    byte_ = lambda a, init_=init_: init_.get(a, image[a - IMAGE_BASE] if 0 <= a - IMAGE_BASE < len(image) else 0)
                    c_, p_, o_ = estkey.normalize_mem([want[i], want_p[i], got[i]], byte_)
                    k_ = estkey.text_match(c_, p_, o_, st_)
                    if k_ == 'keyed':
                        nk_ += 1
                    elif k_ == 'flip':
                        fl_ = estkey.flip_line(n_all + i, seen_c[i], seen_p[i])
                        print('  ' + fl_)
                        if 'OUTSIDE' in fl_:
                            continue        # a flip outside its traced bound is a miss
                        nf_ += 1
                    else:
                        continue
                    got[i] = want[i]
                print(f'  est_sites: {nk_} cases keyed (words within the plain run traced difference + 1 ulp), {nf_} flips; '
                      + estkey.stats_line(st_))
            # Two NaNs agree wherever a float is compared (nan_equal); RR_NANSTRICT=1 or a spec's nan_strict compares their
            # bits too.
            # est_sites: NaN and infinity the console's exactly (magpie 2026-11-23, as default_nan): nan_strict.
            naneq = not (os.environ.get('RR_NANSTRICT') or SPECS[fn].get('nan_strict') or est_)
            bad = [i for i, (e, r) in enumerate(zip(want, got))
                   if e != r and not ((ulp or tol) and close(e, r, inits[i], image, ulp, tol))
                   and not (naneq and nan_equal(e, r, inits[i], image, floats[i], SPECS[fn]['ret']))]
            # denorm_in: [(argument, offset, size)] (magpie 2026-11-21, 0x8251C8C0): input float lanes the exe takes into the
            # vector unit, whose non-Java mode flushes a denormal input to a zero of its sign; ours keeps plain maths (no flush
            # helper). A missed case with a denormal word in those lanes is run again on ours with exactly those words zeroed;
            # it matches only if that run equals the exe's answer exactly (every word and decision). The run counts and lists
            # those cases with the lanes that flushed. A flush of an intermediate lane is not covered.
            if bad and SPECS[fn].get('denorm_in'):
                dn_cases = {}
                for i in bad:
                    init_ = inits[i]
                    word_ = lambda a, init_=init_: int.from_bytes(bytes(init_.get(a + k, image[a + k - IMAGE_BASE] if 0 <= a + k - IMAGE_BASE < len(image) else 0)
                                                                       for k in range(4)), 'big')
                    flushed = []
                    for arg_, off_, size_ in SPECS[fn]['denorm_in']:
                        for a_ in range((floats[i].args[arg_] + off_) & 0xFFFFFFFF, (floats[i].args[arg_] + off_ + size_) & 0xFFFFFFFF, 4):
                            w_ = word_(a_)
                            if w_ & 0x7F800000 == 0 and w_ & 0x7FFFFF:
                                flushed.append((a_, w_))
                    if flushed:
                        dn_cases[i] = flushed
                if dn_cases:
                    starts = [k for k, l_ in enumerate(lines) if l_ == 'c'] + [len(lines)]
                    redo = []
                    for i, flushed in dn_cases.items():
                        case_ = lines[starts[i]:starts[i + 1]]
                        xi = max(k for k, l_ in enumerate(case_) if l_.startswith('x '))
                        redo += case_[:xi] + [f'm {a_:x} {w_ & 0x80000000:08x}' for a_, w_ in flushed] + case_[xi:]
                    out2 = subprocess.run(runner, cwd=root, input='\n'.join(redo) + '\n', capture_output=True, text=True)
                    got2 = out2.stdout.splitlines() if not out2.returncode else []
                    ok2 = []
                    for (i, flushed), r2 in zip(dn_cases.items(), got2):
                        if SPECS[fn].get('text_out') or SPECS[fn].get('dead') or SPECS[fn].get('skip_mem') or SPECS[fn].get('skip_answers'):
                            r2 = text_out_cut(r2, inits[i], touts[i])
                        if r2 == want[i]:
                            ok2.append(i)
                            got[i] = want[i]
                    if ok2:
                        print(f'  denorm_in: {len(ok2)} cases match with their denormal input lanes flushed: '
                              + '; '.join(f'case {n_all + i} ' + ','.join(f'{a_:08x}={w_:08x}' for a_, w_ in dn_cases[i]) for i in ok2))
                    bad = [i for i in bad if want[i] != got[i]]
            # ulp_floats / ulp_mem / ulp_out: the normalised floats within `ulp` of the console's (the count and the largest
            # difference reported).
            sp_ = SPECS[fn]
            TOL_SEEN.clear()
            if bad and sp_.get('ret_bound'):
                # ret_bound: the f1 result within the case's own bound (see the key's note above).
                rb_n, rb_worst, rb_at = 0, 0.0, None
                f32_ = lambda t: struct.unpack('>f', struct.pack('>I', int(t, 16)))[0]
                for i in bad:
                    e_, o_ = want[i].split(' | '), got[i].split(' | ')
                    if len(e_) != 3 or len(o_) != 3 or e_[0] == o_[0] or not all(re.fullmatch('[0-9a-f]{1,8}', t) for t in (e_[0], o_[0])):
                        continue
                    init_ = inits[i]
                    word_ = lambda a, init_=init_: int.from_bytes(bytes(init_.get(a + k, image[a + k - IMAGE_BASE] if 0 <= a + k - IMAGE_BASE < len(image) else 0)
                                                                       for k in range(4)), 'big')
                    bound_ = sp_['ret_bound'](word_, floats[i].args)
                    err_ = abs(f32_(e_[0]) - f32_(o_[0]))
                    if not (math.isfinite(err_) and bound_ > 0 and err_ <= bound_):
                        continue
                    rb_n += 1
                    if err_ / bound_ > rb_worst:
                        rb_worst, rb_at = err_ / bound_, n_all + i
                    got[i] = ' | '.join([e_[0]] + o_[1:])
                bad = [i for i in bad if want[i] != got[i]]
                if rb_n:
                    print(f'  ret_bound: {rb_n} cases with f1 within its bound; largest error {rb_worst:.3g} of the bound (case {rb_at})')
            sb_used = {}
            if bad and sp_.get('step_bound'):
                # step_bound: a truncated value one step off within the case's own bound (see the key's note above).
                for i in bad:
                    e_, o_ = want[i].split(' | '), got[i].split(' | ')
                    if len(e_) < 2 or len(e_) != len(o_):
                        continue
                    et_, ot_ = e_[1].split(' '), o_[1].split(' ')
                    if len(et_) != len(ot_):
                        continue
                    init_ = inits[i]
                    word_ = lambda a, init_=init_: int.from_bytes(bytes(init_.get(a + k, image[a + k - IMAGE_BASE] if 0 <= a + k - IMAGE_BASE < len(image) else 0)
                                                                       for k in range(4)), 'big')
                    answered_ = getattr(floats[i], 'answered', [])
                    rows_ = []
                    for k_, (a_, b_) in enumerate(zip(et_, ot_)):
                        if a_ == b_ or '(' not in a_ or a_.split('(')[0] != b_.split('(')[0]:
                            continue
                        hook_ = sp_['step_bound'].get(int(a_.split('(')[0], 16))
                        r_ = hook_ and hook_(word_, answered_, et_, ot_, k_)
                        if not r_:
                            continue
                        gap_, bound_ = r_
                        if not (math.isfinite(gap_) and bound_ > 0 and gap_ <= bound_):
                            continue
                        # The exe's integer arguments in ours; its floats stay ours, for the other keys (rel_floats).
                        ot_[k_] = a_.split(')', 1)[0] + ')' + b_.split(')', 1)[1]
                        rows_.append((k_, gap_, bound_))
                    if rows_:
                        got[i] = ' | '.join([o_[0], ' '.join(ot_)] + o_[2:])
                        sb_used[i] = rows_
                bad = [i for i in bad if want[i] != got[i]]
            scaled_on_ = sp_.get('scaled_ret') or sp_.get('scaled_show') or sp_.get('scaled_out') or sp_.get('rel_mem') or sp_.get('scaled_div')
            if bad and (sp_.get('ulp_floats') or sp_.get('ulp_mem') or sp_.get('ulp_out') or sp_.get('ulp_shown') or sp_.get('rel_floats')
                        or sp_.get('tol_out') or sp_.get('tol_mem') or sp_.get('tol_ptr') or sp_.get('tol_argptr')
                        or sp_.get('tol_fn') or sp_.get('ulp_flush') or scaled_on_ or sp_.get('ulp_words') or sp_.get('word_bound') or sp_.get('skip_words')
                        or sp_.get('shown_bound')):
                WORDS_SEEN.clear()
                near_, worst_, relw_, relat_, scw_ = [], 0, 0.0, None, 0.0
                rel_ = {'floats': sp_.get('rel_floats', {}), 'tol': sp_.get('rel_tol', 1e-4), 'floor': sp_.get('rel_floor', 1e-3)}
                sc_ = ({'ret': sp_.get('scaled_ret', False), 'show': sp_.get('scaled_show', ()), 'mem': sp_.get('scaled_mem', ()),
                        'arg': sp_.get('scaled_arg', ()), 'n': sp_.get('scaled_n', 8), 'floor': sp_.get('scaled_floor', 1e-5),
                        'out': sp_.get('scaled_out', ()), 'rel': sp_.get('rel_mem', ()),
                        'rel_tol': sp_.get('rel_mem_tol', 1e-4), 'rel_floor': sp_.get('rel_mem_floor', 10.0),
                        'div': sp_.get('scaled_div', ())}
                       if scaled_on_ else None)
                ntol_ = 0
                nflush_, cflush_ = 0, 0
                for i in bad:
                    TOL_SEEN.pop('used', None)
                    FLUSH_SEEN[0] = 0
                    ok_, d_ = ulp_scoped(want[i], got[i], inits[i], image, floats[i], sp_.get('ulp_floats', {}), sp_.get('ulp_n', 1), rel_,
                                         sp_.get('ulp_flush', False), sp_.get('ulp_terms'), sp_.get('ulp_terms_n', 4),
                                         sp_.get('ulp_shown'), sp_.get('ulp_abs'), sc_,
                                         {'ulp': sp_.get('ulp_words', ()), 'bound': sp_.get('word_bound'),
                                          'skip': sp_.get('skip_words'), 'shown': sp_.get('shown_bound')})
                    if ok_:
                        near_.append(i)
                        ntol_ += bool(TOL_SEEN.get('used'))
                        nflush_ += FLUSH_SEEN[0]
                        cflush_ += bool(FLUSH_SEEN[0])
                        worst_ = max(worst_, d_[0])
                        scw_ = max(scw_, d_[3])
                        if d_[1] > relw_:
                            relat_ = (i, d_[2])
                        relw_ = max(relw_, d_[1])
                if near_:
                    print(f'  {len(near_)} cases within ulp of the console (normalised floats; largest difference {worst_} ulp'
                          + (f'; places largest relative difference {relw_:.3g}' if sp_.get('rel_floats') else '')
                          + (f'; derived words largest {scw_:.3g} of their scaled tolerance' if scaled_on_ else '')
                          + (f'; ulp_words largest {WORDS_SEEN.get("ulp", 0.0):.3g} of their count' if sp_.get('ulp_words') else '')
                          + (f'; word_bound largest {WORDS_SEEN.get("bound", 0.0):.3g} of its bound' if sp_.get('word_bound') else '')
                          + (f'; shown_bound largest {WORDS_SEEN.get("shown", 0.0):.3g} of its bound' if sp_.get('shown_bound') else '') + ')')
                    # RR_REL_DETAIL: the worst tolerated place (its case, the exe's floats and ours), and the spec's
                    # rel_detail(init, place) for where it came from.
                    if os.environ.get('RR_REL_DETAIL') and relat_ and relat_[1]:
                        ci, (d, xs, ys) = relat_
                        print(f'  worst relative place: case {ci}, exe {xs}, ours {ys}, difference {d:.3g}')
                        if sp_.get('rel_detail'):
                            print('   ', sp_['rel_detail'](inits[ci], xs))
                if sp_.get('ulp_flush'):
                    print(f'  ulp_flush: {nflush_} shown words accepted as a denormal against a zero, in {cflush_} cases')
                if ntol_:
                    print(f'  {ntol_} cases within tol_out / tol_mem: largest error {TOL_SEEN["err"]:.3g} (its tolerance {TOL_SEEN["at_tol"]:.3g})')
                if 'beyond' in TOL_SEEN:
                    print(f'  largest tolerated-word error beyond its tolerance: {TOL_SEEN["beyond"]:.3g}')
                bad = [i for i in bad if i not in near_]
            if sb_used:
                # Each case that took step_bound and then matched: its calls (log positions), gaps and bounds.
                sb_ok_ = [i for i in sorted(sb_used) if i not in bad]
                print(f'  step_bound: {len(sb_ok_)} cases matched with a value one step off within its bound' +
                      ''.join(f'; case {n_all + i}: ' + ', '.join(f'call {k_} gap {g_:.3g} bound {b_:.3g}' for k_, g_, b_ in sb_used[i])
                              for i in sb_ok_))
            if bad and sp_.get('flip_bound'):
                # flip_bound (magpie's 2026-11-15 flip bound, traced per case): a spec callable
                # `flip_bound(end, init, args)` giving [(label, gap, bound)]: each decision the case's outcome turns on,
                # the exe's deciding value's distance from its boundary, and its bound (2 ulp of the largest term
                # feeding it plus the traced keys of what feeds it). A case that still misses counts as a flip when one
                # of its decisions is within its bound; each is listed with its gap and bound.
                fl_ = []
                for i in bad:
                    e_ = want[i].split(' | ')
                    me_ = parse_runs(e_[2]) if len(e_) > 2 else {}

                    def rd_(m_, at, init_=inits[i]):
                        return bytes(m_.get(at + k, init_.get(at + k, image[at + k - IMAGE_BASE] if 0 <= at + k - IMAGE_BASE < len(image) else 0))
                                     for k in range(4))
                    end_f_ = lambda at, me_=me_, rd_=rd_: struct.unpack('>f', rd_(me_, at))[0]
                    init_f_ = lambda at, rd_=rd_: struct.unpack('>f', rd_({}, at))[0]
                    rows_ = [r_ for r_ in sp_['flip_bound'](end_f_, init_f_, floats[i].args) if math.isfinite(r_[1]) and r_[1] <= r_[2]]
                    if rows_:
                        fl_.append((i, rows_))
                if fl_:
                    print(f'  flip_bound: {len(fl_)} counted flips' + ''.join(
                        f'; case {n_all + i}: ' + ', '.join(f'{l_} gap {g_:.3g} bound {b_:.3g}' for l_, g_, b_ in r_) for i, r_ in fl_))
                    flipped_ = {i for i, _ in fl_}
                    bad = [i for i in bad if i not in flipped_]
            for i in bad[:max(0, int(os.environ.get('RR_BAD', 2)) - n_shown)]:
                n_shown += 1
                wd = int(os.environ.get('RR_WIDTH', 600))
                print(f'  case {n_all + i}:\n    exe  {want[i][:wd]}\n    ours {got[i][:wd]}')
            if len(got) != len(want):
                print(f'  ours gave {len(got)} answers for {len(want)}')
            ok = len(want) - len(bad) if len(got) == len(want) else 0
            calls = sum(w.count('(') for w in want)
            n_ok, n_all, n_calls = n_ok + ok, n_all + len(want), n_calls + calls
            if FAILFAST and ok != len(want):
                # RR_FAILFAST: a miss in this chunk; the function fails whatever the rest give.
                failfast_ = stop_ = True
                missed_.add(fn)
            # RR_TOPUP: one more chunk, on from the last case drawn, while short of the count and under the cap.
            drawn_ = (part_[-1] + 1) if part_ else len(ks)
            if TOPUP and ci_ == len(parts_) - 1 and not stop_ and ks and n_all < target_n and drawn_ < TOPUP * target_n:
                parts_.append(list(range(drawn_, min(drawn_ + step_, TOPUP * target_n))))
        if broke_:
            DROPS.clear()
            continue
        if (cpath and cached is None and acc_ is not None and not hangs_
                and (not failfast_ or all_faulted_ or (TOPUP and n_all >= target_n)
                     or (not TOPUP and n_all + dropped >= target_n))):
            try:
                import glob, lzma
                blob = lzma.compress(pickle.dumps((acc_[0], acc_[1], dropped, acc_[2], acc_[3], acc_[4], dict(DROPS), all_faulted_)
                                                  + ((acc_[5], acc_[6], acc_[7]) if est_ else ()), pickle.HIGHEST_PROTOCOL), preset=1)
                if len(blob) > 64 << 20:
                    raise ValueError('too big to keep')     # a function whose cases hold huge memory images is just rerun
                if sum(e.stat().st_size for e in os.scandir(os.path.dirname(cpath))) > int(os.environ.get('RR_CACHE_GB', 20)) << 30:
                    raise ValueError('cache full')          # the folder's budget (RR_CACHE_GB, 20 by default) is never passed
                for old in glob.glob(os.path.join(os.path.dirname(cpath), os.path.basename(cpath).rsplit('_', 1)[0] + '_*.pkl')):
                    try:
                        os.remove(old)                      # one entry per function: a changed spec or tool replaces it
                    except FileNotFoundError:
                        pass
                tmp_ = cpath + f'.{os.getpid()}.tmp'
                open(tmp_, 'wb').write(blob)
                os.replace(tmp_, cpath)
            except Exception:
                pass
        if os.environ.get('RR_STATES') and not os.environ.get('RR_REPLAY'):
            os.makedirs(os.environ['RR_STATES'], exist_ok=True)
            pickle.dump(states, open(os.path.join(os.environ['RR_STATES'], f"{fn:08X}_{seed_}.pkl"), 'wb'))
        if SNAP_CASES:
            print(f'  {fn:08X} snapshot cases drawn: ' + ', '.join(f'{k} {v}' for k, v in sorted(SNAP_CASES.items())))
            SNAP_CASES.clear()
        if fn in COV_BLOCKS:
            _miss = [a for a in COV_BLOCKS[fn] if a not in COV_SEEN]
            print(f'  {fn:08X} blocks: {len(COV_BLOCKS[fn]) - len(_miss)}/{len(COV_BLOCKS[fn])} never: ' + ' '.join(f'{a:08X}' for a in _miss))
        if os.environ.get('RR_COV'):
            print(f'  {fn:08X} reached: ' + ' '.join(f'{a}:{k}' for a, k in sorted(cov_.items())))
        if os.environ.get('RR_PCCOV') and getattr(g, 'seen_pcs', None) is not None:
            # RR_PCCOV=1: how much of the function its cases ran, and where the parts not run start (its size from functions.csv).
            size_ = next((int(l.split(',')[1]) for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '../../../rust/docs/function-index/functions.csv')) if l.startswith(f'{fn:08X},') or l.lower().startswith(f'{fn:08x},')), 0)
            ins_ = range(fn, fn + size_, 4)
            hit_ = [a_ for a_ in ins_ if a_ in g.seen_pcs]
            gaps_ = [a_ for a_ in ins_ if a_ not in g.seen_pcs and (a_ - 4) in g.seen_pcs]
            print(f'  {fn:08X} pcs {len(hit_)}/{len(ins_)} gaps: ' + ' '.join(f'{a_:08X}' for a_ in gaps_[:24]))
        why = ''.join(f', {n} {k}' for k, n in sorted(DROPS.items()) if k not in ('GuestError', 'Hung'))
        hung_ = f'; {len(hangs_)} HUNG' if hangs_ else ''
        stopped_ = (f'; stopped: all {all_faulted_} cases of the first chunk faulted' if all_faulted_ else
                    '; stopped at the first chunk with a miss (RR_FAILFAST)' if failfast_ else '')
        DROPS.clear()
        if TOPUP:
            short_ = ((f'; short: {n_all} of {target_n} compared' if all_faulted_ or failfast_ else
                       f'; short: {n_all} of {target_n} compared within the cap of {TOPUP * target_n} drawn') if n_all < target_n else '')
            print(f'{fn:08X}: {n_ok}/{n_all} cases match ({n_all} compared of {n_all + dropped} drawn, {dropped} dropped: the exe faulted{why}; {n_calls} calls made{short_}{stopped_}){hung_}{tag_}')
            failed += n_all < target_n
        else:
            print(f'{fn:08X}: {n_ok}/{n_all} cases match ({dropped} dropped: the exe faulted{why}; {n_calls} calls made{stopped_}){hung_}{tag_}')
        if os.environ.get('RR_CALLCOUNT'):
            print('  reached', ' '.join(f'{k:x}:{v}' for k, v in sorted(CALLCOUNT.items())))
            CALLCOUNT.clear()
        failed += n_ok != n_all or not n_all or bool(hangs_)
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
