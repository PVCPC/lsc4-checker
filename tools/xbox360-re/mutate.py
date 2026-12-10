#!/usr/bin/env python3
# Mutation check (board row Z4a, after `flat`): does a function's renderready_native check catch a wrong port? Branch
# coverage says nothing about a function with no conditional branch. Here the EXE side is changed instead of ours, so
# nothing rebuilds: one instruction of the function's own PowerPC code at a time is replaced by a near miss (add for
# subf, a load offset one field over, a store left out, a shift one bit off, ... see `mutants`), the standard check
# runs it against the unchanged port, and any mismatch kills the mutant. A mutant no check kills is either equivalent
# (the change cannot show, e.g. a mask bit the next instruction clears anyway) or a mistake the check would let
# through; the run lists every survivor with its instruction, so a reader can tell which.
#
#   GTA4_IMAGE=<TU8 image> RR_RUNNER=<built renderready_cases> python3 tools/xbox360-re/mutate.py [--max N] [--seed S] <fn> ...
#   python3 tools/xbox360-re/mutate.py --pick N --seed S        N random `flat` functions (coverage.csv) with a spec
#   python3 tools/xbox360-re/mutate.py                          the self-test (with GTA4_IMAGE: also the patching)
#
# Each function: first the plain check (the exe as it is) must pass, else `baseline red` and no mutants. Then each
# mutant runs seed 1 (RR_TOPUP=10, the coverage run's cases), stopping at the first chunk of RR_CHUNK (100) cases with
# a miss (RR_FAILFAST: the same verdict, sooner). A survivor runs again on the gate's seeds 11-26 x 125. A mutant is
# killed only by a compared case that misses (a `k/n cases match` line with k < n). A run that fails with no miss
# (every case faulted, too few compared, a harness error) kills nothing by itself. It is killed only when it faults on
# a case the exe ran clean: the baseline's kept cases (RR_STATES) are replayed one at a time on the mutant (up to
# FAULT_TRIES of them), and the first one dropped on a guest fault (no other drop kind) kills it. Else it counts as
# `faulted`, a survivor: one that faults only where the exe faults too, or only fails by a harness error, shows nothing.
# Mutants listed in rust/docs/function-index/equivalent_mutants.csv (function, mutant `<address>:<word>`, the
# reason: read by hand, or `static: ...` shown from the exe's code by mutequiv.py) are equivalent: not run, not counted. Line per function:
# `MUT <fn>: <pass|fail> <killed>/<mutants> killed (<seed 1>, <seeds 11-26>), <faulted> faulted, <equivalent> equivalent
# of <candidates>; <secs> s` then `  SURVIVED <address>:<word> <what>: <instruction> -> <mutant>` per survivor
# (`FAULTED` in place of SURVIVED for a faulted one). A function passes when it has mutants other than equivalent ones
# and every one of those is killed. --max (default 30) samples that many of the candidates (--seed picks them) when
# there are more than 200, so a big function is a sample, not every mutant: its line then ends
# `(sampled: <n> of them tried)`.
# Checker audit 3: M3, a function whose candidates plant a mistake on fewer than half of its working instructions (all
# but the frame's bookkeeping and branches) reads `MUT <fn>: weak break test: ...` and runs no mutant (reach()). M4, an
# equivalent_mutants.csv line holds only when accepted(): a `static:` one only if mutequiv.py shows it again now. A line
# read by hand never holds (checker audit 5 M14: each one took a planted mistake off the row on its word): it stays in
# the csv as a note, and its mutant runs like any other until mutequiv.py can show it. A line that does not hold is
# run like any mutant and listed `  NOT EQUIVALENT <address>:<word> (equivalent_mutants.csv): <why>`.
# Checker audit 4 L7: every candidate is tried when there are ALL_UNDER (200) or fewer, whatever --max says (picked());
# --max is the sample's size only above that. And the M3 floor counts an instruction only when one of its planted
# mistakes is left once the accepted equivalent ones are taken out: one whose every mistake is equivalent is not covered.
# Checker audit 3 M2: the line ends `; checker <hash> spec <hash>` (a proof line's two), and `csv` writes them into
# rust/docs/function-index/mutation_flat.csv. Once proved.csv exists and mutation_flat.csv has those columns, a pass
# counts only under the checker and the row's spec as they are now (a pass line held no hash and never went stale).
# `csv` reads a weak line as fail (its text the note) and a sampled pass as a pass (checker audit 4).
#   python3 tools/xbox360-re/mutate.py csv <mutate output> ...  the MUT lines into mutation_flat.csv (a later one wins)
import io, os, random, re, sys, time
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)       # mutequiv.py, also under `python -I`
NOP = 0x60000000

# ---- the mutants: (new word, what) for one instruction word ----
# Two-source ops each swapped for its near miss; commutative ones are never source-swapped (that is equivalent).
XO31 = {266: 40, 40: 266, 10: 8, 8: 10, 138: 136, 136: 138, 491: 459, 459: 491, 75: 11, 11: 75, 489: 457, 457: 489}
X31 = {28: 444, 444: 28, 316: 444, 60: 28, 412: 444, 476: 28, 124: 444, 284: 316,       # and/or/xor, andc, orc, nand, nor, eqv
       24: 536, 536: 24, 792: 536, 27: 539, 539: 27, 794: 539}                          # slw/srw, sraw, sld/srd, srad
SWAP_XO31 = {40, 8, 136, 491, 459, 489, 457}             # subf.. divw..: rA, rB swapped
SWAP_X31 = {24, 536, 792, 27, 539, 794, 60, 412}         # shifts, andc, orc: rS, rB swapped
EXT31 = {954, 922, 986}                                  # extsb / extsh / extsw: dropped (a plain mr)
IMM = {7, 8, 12, 13, 14, 15, 24, 25, 26, 27, 28, 29}     # mulli subfic addic addic. addi addis ori oris xori xoris andi. andis.
# D-form loads / stores: opcode -> (size, store, update, size-swap opcode)
MEM = {32: (4, 0, 0, 40), 33: (4, 0, 1, None), 34: (1, 0, 0, 40), 35: (1, 0, 1, None), 40: (2, 0, 0, 34),
       41: (2, 0, 1, None), 42: (2, 0, 0, 40), 43: (2, 0, 1, None), 36: (4, 1, 0, 44), 37: (4, 1, 1, None),
       38: (1, 1, 0, 44), 39: (1, 1, 1, None), 44: (2, 1, 0, 38), 45: (2, 1, 1, None), 48: (4, 0, 0, 50),
       49: (4, 0, 1, None), 50: (8, 0, 0, 48), 51: (8, 0, 1, None), 52: (4, 1, 0, 54), 53: (4, 1, 1, None),
       54: (8, 1, 0, 52), 55: (8, 1, 1, None)}
# lhz -> lha too (a sign extension forgotten or added)
MEM_EXTRA = {40: 42}
# X-form indexed loads / stores: xo -> (store, swap xo)
MEMX = {23: (0, 279), 279: (0, 87), 87: (0, 279), 343: (0, 279), 21: (0, 23), 535: (0, 599), 599: (0, 535),
        534: (0, 23), 790: (0, 279),
        151: (1, 407), 407: (1, 215), 215: (1, 407), 149: (1, 151), 663: (1, 727), 727: (1, 663), 662: (1, 151), 918: (1, 407)}
# Floats (op 63 double, 59 single): A-form xo5 -> near miss; X-form (op 63) xo10 -> near miss
FA = {21: 20, 20: 21, 29: 28, 28: 29, 31: 30, 30: 28}    # fadd/fsub, fmadd/fmsub, fnmadd -> fnmsub, fnmsub -> fmsub
FX = {40: 72, 264: 72, 136: 264, 12: 72, 15: 14, 14: 15}  # fneg/fabs -> fmr, fnabs -> fabs, frsp -> fmr, fctiwz/fctiw


def _set(w, shift, bits, v):
    m = ((1 << bits) - 1) << shift
    return (w & ~m) | ((v << shift) & m)


def frame(w):
    """The stack frame's own bookkeeping, which a port has no counterpart for: saves / restores below r1 (negative
    displacement), stwu / stdu / addi on r1, mflr / mtlr. Never mutated."""
    op, ra = w >> 26, (w >> 16) & 31
    d = w & 0xFFFF
    if ra == 1 and op in MEM and (d & 0x8000 or MEM[op][2]):
        return True
    if ra == 1 and op in (58, 62) and (d & 0x8000 or w & 3 == 1):
        return True
    if op == 14 and (w >> 21) & 31 == 1:                 # addi r1, ...
        return True
    return op == 31 and (w >> 1) & 0x3FF in (339, 467) and ((w >> 16) & 31 | ((w >> 11) & 31) << 5) == 8   # mflr / mtlr


def mutants(w):
    """Every near miss of one instruction word, as (new word, what). Empty for words left alone: branches and calls
    (the call log already compares every call), VMX / VMX128, float compares, the frame's bookkeeping. Checker audit 2
    M10: integer compares get theirs (immediate +/-1, signed for unsigned), and fsel its selector swapped with a pick."""
    out = []
    op = w >> 26
    if frame(w):
        return out
    rs, ra, rb = (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
    if op in (10, 11):                                   # cmpli / cmpi: off by one, signedness
        out += [(_set(w, 0, 16, (w + k) & 0xFFFF), f'compare immediate {k:+d}') for k in (1, -1)]
        out.append((_set(w, 26, 6, 21 - op), 'compare signedness'))
    elif op == 31 and (w >> 1) & 0x3FF in (0, 32):       # cmp / cmpl: signedness
        out.append((_set(w, 1, 10, 32 - ((w >> 1) & 0x3FF)), 'compare signedness'))
    elif op == 31:
        xo9, xo10 = (w >> 1) & 0x1FF, (w >> 1) & 0x3FF
        if xo9 in XO31:
            out.append((_set(w, 1, 9, XO31[xo9]), 'op swap'))
            if xo9 in SWAP_XO31 and ra != rb:
                out.append((_set(_set(w, 16, 5, rb), 11, 5, ra), 'sources swapped'))
        elif xo9 == 104:                                 # neg rD, rA -> mr rD, rA
            out.append(((31 << 26) | (ra << 21) | (rs << 16) | (ra << 11) | (444 << 1), 'neg dropped'))
        elif xo10 in X31 and not (xo10 in (28, 444) and rs == rb):   # mr (or r, s, s) is left alone
            out.append((_set(w, 1, 10, X31[xo10]), 'op swap'))
            if xo10 in SWAP_X31 and rs != rb:
                out.append((_set(_set(w, 21, 5, rb), 11, 5, rs), 'sources swapped'))
        elif xo10 == 824:                                # srawi: shift one off
            out += [(_set(w, 11, 5, (rb + k) & 31), f'shift {k:+d}') for k in (1, -1)]
        elif xo10 in EXT31:
            out.append(((31 << 26) | (rs << 21) | (ra << 16) | (rs << 11) | (444 << 1), 'sign extension dropped'))
        elif xo10 in MEMX:
            store, swap = MEMX[xo10]
            out.append((_set(w, 1, 10, swap), 'access size / kind'))
            if store:
                out.append((NOP, 'store dropped'))
    elif op in IMM and not (w == NOP):
        out += [(_set(w, 0, 16, (w + k) & 0xFFFF), f'immediate {k:+d}') for k in (1, -1)]
    elif op in MEM:
        size, store, update, swap = MEM[op]
        d = w & 0xFFFF
        out += [(_set(w, 0, 16, (d + k) & 0xFFFF), f'offset {k:+d}') for k in (size, -size)]
        if swap is not None:
            out.append((_set(w, 26, 6, swap), 'access size'))
        if op in MEM_EXTRA:
            out.append((_set(w, 26, 6, MEM_EXTRA[op]), 'signed load'))
        if store and not update:
            out.append((NOP, 'store dropped'))
    elif op in (58, 62) and w & 3 in (0, 2):             # ld / lwa / std: DS-form
        size = 4 if w & 3 == 2 else 8
        d = w & 0xFFFC
        out += [(_set(w, 2, 14, ((d + k) & 0xFFFF) >> 2), f'offset {k:+d}') for k in (size, -size)]
        if w & 3 == 0:
            out.append(((w & 0x03FFFFFC) | ((36 if op == 62 else 32) << 26), 'access size'))   # std -> stw, ld -> lwz
        if op == 62:
            out.append((NOP, 'store dropped'))
    elif op in (20, 21, 23):                             # rlwimi / rlwinm / rlwnm
        for name, sh in (('shift', 11), ('mask begin', 6), ('mask end', 1)):
            if name == 'shift' and op == 23:
                continue
            v = (w >> sh) & 31
            out += [(_set(w, sh, 5, (v + k) & 31), f'{name} {k:+d}') for k in (1, -1)]
    elif op == 30 and (w >> 2) & 7 in (0, 1, 2, 3):      # rldicl / rldicr / rldic / rldimi
        sh = ((w >> 11) & 31) | ((w >> 1) & 1) << 5
        for k in (1, -1):
            s = (sh + k) & 63
            out.append((_set(_set(w, 11, 5, s & 31), 1, 1, s >> 5), f'shift {k:+d}'))
    elif op in (59, 63):
        xo5, xo10 = (w >> 1) & 31, (w >> 1) & 0x3FF
        fa, fb, fc = ra, rb, (w >> 6) & 31
        if xo5 in FA:
            out.append((_set(w, 1, 5, FA[xo5]), 'float op swap'))
        if xo5 in (20, 18) and fa != fb:                 # fsub / fdiv: sources swapped
            out.append((_set(_set(w, 16, 5, fb), 11, 5, fa), 'sources swapped'))
        if xo5 in (28, 29, 30, 31, 23) and fb != fc:     # fmadd family: A*B+C; fsel: the two picks swapped
            out.append((_set(_set(w, 11, 5, fc), 6, 5, fb), 'sources swapped'))
        if xo5 == 23 and fa != fc:                       # fsel: selects on a pick instead of the selector
            out.append((_set(_set(w, 16, 5, fc), 6, 5, fa), 'fsel selector swapped'))
        if op == 63 and xo5 < 18 and xo10 in FX:
            out.append((_set(w, 1, 10, FX[xo10]), 'float op swap'))
    return out


def candidates(image, fn, size):
    """(address, word, new word, what) for every mutant of the function's body."""
    base = 0x82000000
    out = []
    for a in range(fn, fn + size, 4):
        w = int.from_bytes(image[a - base:a - base + 4], 'big')
        out += [(a, w, m, what) for m, what in mutants(w) if m != w]
    return out


def reach(image, fn, size, cand, eq=()):
    """Checker audit 3 M3: (instructions with a planted mistake, working instructions): working = every instruction but
    the frame's bookkeeping and branches / calls / returns (op 16-19). A pass needs the first to be at least half the
    second; under that the row reads `weak break test`, however many of its mutants are killed. Checker audit 4 L7:
    a mistake in `eq` (the accepted equivalent ones, (address, mutant word)) is not counted as planted."""
    words = (int.from_bytes(image[a - 0x82000000:a - 0x82000000 + 4], 'big') for a in range(fn, fn + size, 4))
    return (len({c[0] for c in cand if (c[0], c[2]) not in eq}),
            sum(1 for w in words if not frame(w) and w >> 26 not in (16, 17, 18, 19)))


ALL_UNDER = 200


def picked(cand, n_max, seed, fn):
    """Checker audit 4 L7: the candidates a run tries: all of them when there are ALL_UNDER or fewer, else a sample of
    n_max (--max; the seed and the function pick it)."""
    if len(cand) <= ALL_UNDER:
        return sorted(cand)
    return sorted(random.Random(seed * 0x10000 + (fn & 0xFFFF)).sample(cand, min(n_max, len(cand))))


def accepted(m, fn, size, a, mw, reason, cache):
    """Checker audit 3 M4: '' when an equivalent_mutants.csv line holds, else why not. A `static:` line must come back
    from mutequiv.py (`m`, its Machine over the image) now, so a typed one is never taken on its word. A line read by
    hand never holds (checker audit 5 M14; before, naming another instruction of the function by address was enough)."""
    if reason.startswith('static:'):
        try:
            return '' if m.equivalent(fn, size, a, mw, cache) else 'static, but mutequiv.py does not show it'
        except Exception as e:                           # never taken on its word: the mutant runs
            return f'static, but mutequiv.py stopped ({e!r})'
    return 'read by hand, which is not taken on its word (checker audit 5 M14): it runs until mutequiv.py shows it'


def disasm(w, a):
    import pypcode
    ctx = getattr(disasm, 'ctx', None) or pypcode.Context('PowerPC:BE:64:64-32addr')
    disasm.ctx = ctx
    try:
        i = ctx.disassemble(w.to_bytes(4, 'big'), a, 0, 0, 1).instructions[0]
        return f'{i.mnem} {i.body}'.strip()
    except Exception:
        return f'.long {w:08x}'


# ---- running the check on a mutant ----
def _check(rn, fn, patch, env):
    """renderready_native's own main() on `fn`, the exe's code with `patch` ((address, word) or None) in it.
    Returns (exit code, its output). Checker audit 5 L2: a spec's default_nan (ppcrun.DEFAULT_NAN, which main() sets
    for its one function) ends with the call, so a later function is not judged under it. (vmx_console's
    vmxpatch.console() changes nothing: the console's lanes are the default.)"""
    import ppcguest, ppcrun

    class Mutant(ppcguest.Guest):
        def __init__(self, *a):
            super().__init__(*a)
            if patch:   # (address, word), or [(address, bytes)] (cpp_mutate.py's compiled mutants)
                for a, b in patch if isinstance(patch, list) else [(patch[0], patch[1].to_bytes(4, 'big'))]:
                    self.write(a, b)
                    self.code_end = max(self.code_end, a + len(b))   # a mutant moved to a cave past the code
                self._snap = {n: bytes(p) for n, p in self.ram.items()}   # reset() gives it back every case
                self.reset()
    rn.Guest = Mutant
    old, nan = {k: os.environ.get(k) for k in env}, ppcrun.DEFAULT_NAN
    os.environ.update(env)
    sys.argv = ['renderready_native.py', f'{fn:08X}']
    buf = io.StringIO()
    try:
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):
            try:
                rn.main()
                code = 0
            except SystemExit as e:
                code = e.code or 0
            except Exception as e:                       # a harness error on a mutant: the check did not pass
                print(f'{fn:08X}: error {e!r}')
                code = 2
    finally:
        ppcrun.DEFAULT_NAN = nan
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return code, buf.getvalue()


SEED1 = {'RR_SEED': '1', 'RR_CHUNK': '100'}
GATE = {'RR_SEEDS': '11-26', 'RR_CASES': '125', 'RR_CHUNK': '125'}
FAULT_TRIES = 20


def faults_where_clean(rn, fn, patch, states):
    """The mutant drops on a guest fault one of the cases the exe ran clean (`states`: the baseline's RR_STATES
    file, kept index -> (case, random state)), replayed alone on the same inputs."""
    import pickle
    if not os.path.exists(states):
        return False
    kept = sorted(pickle.load(open(states, 'rb')))
    for i in kept[:: max(1, len(kept) // FAULT_TRIES)][:FAULT_TRIES]:
        code, out = _check(rn, fn, patch, {'RR_SEED': '1', 'RR_REPLAY': f'{states}:{i}'})
        if fault_drop(out):
            return True
    return False


def fault_drop(out):
    """A result line with a case dropped on a guest fault and no other drop kind (`, <n> Stalled` etc.)."""
    return bool(re.search(r'^[0-9A-F]{8}: \d+/\d+ cases match \((?:[^;]*?drawn, )?[1-9]\d* dropped: the exe faulted;',
                          out, re.M))


def mutate(rn, fn, size, image, n_max, seed):
    t0 = time.monotonic()
    cand = candidates(image, fn, size)
    if not cand:
        print(f'MUT {fn:08X}: fail no mutants (nothing in it this tool changes: calls, branches, VMX only)', flush=True)
        return
    import mutequiv
    mq, mcache, eq, refused = mutequiv.Machine(image), {}, set(), []
    for (a, m), why in equivalent().get(fn, {}).items():
        no = accepted(mq, fn, size, a, m, why, mcache)
        if no:
            refused.append((a, m, no))
        else:
            eq.add((a, m))
    hit, work = reach(image, fn, size, cand, eq)         # audit 4 L7: after the equivalent ones are out
    if 2 * hit < work:
        print(f'MUT {fn:08X}: weak break test: planted mistakes on {hit} of its {work} working instructions, under half '
              f'(no mutant run); {time.monotonic() - t0:.1f} s', flush=True)
        return
    import tempfile
    sdir = tempfile.mkdtemp(prefix='mutstates')
    states = os.path.join(sdir, f'{fn:08X}_1.pkl')
    code, out = _check(rn, fn, None, {**SEED1, 'RR_STATES': sdir})
    if code:
        last = out.strip().splitlines()[-1:] or ['']
        print(f'MUT {fn:08X}: fail baseline red ({last[0][:200]}); {time.monotonic() - t0:.1f} s', flush=True)
        return
    pick = picked(cand, n_max, seed, fn)
    k1 = k2 = k3 = 0
    surv, faulted, n_eq = [], [], 0
    for a, w, m, what in pick:
        if (a, m) in eq:
            n_eq += 1
            continue
        code, out = _check(rn, fn, (a, m), SEED1)
        if not code:
            code, out = _check(rn, fn, (a, m), GATE)
            if code and missed(out):
                k2 += 1
                continue
        elif missed(out):
            k1 += 1
            continue
        if code and faults_where_clean(rn, fn, (a, m), states):
            k3 += 1
            continue
        (faulted if code else surv).append((a, w, m, what))
    import shutil
    shutil.rmtree(sdir, ignore_errors=True)
    n = len(pick) - n_eq
    ok = 'pass' if n and k1 + k2 + k3 == n else 'fail'
    print(f'MUT {fn:08X}: {ok} {k1 + k2 + k3}/{n} killed ({k1} seed 1, {k2} seeds 11-26, {k3} by a fault on a case the '
          f'exe ran clean), {len(faulted)} faulted, '
          f'{n_eq} equivalent of {len(cand)}{f" (sampled: {len(pick)} of them tried)" if len(pick) < len(cand) else ""}; '
          f'{time.monotonic() - t0:.1f} s; {stamp(rn, fn)}', flush=True)
    for tag, on in (('SURVIVED', surv), ('FAULTED', faulted)):
        for a, w, m, what in on:
            print(f'  {tag} {a:08X}:{m:08X} {what}: {disasm(w, a)} -> {disasm(m, a)}', flush=True)
    for a, m, no in refused:
        print(f'  NOT EQUIVALENT {a:08X}:{m:08X} (equivalent_mutants.csv): {no}', flush=True)


def missed(out):
    """A compared case that missed: a `k/n cases match` line with k < n (not a run that failed only by faulting)."""
    return any(int(k) < int(n) for k, n in re.findall(r'^[0-9A-F]{8}: (\d+)/(\d+) cases match', out, re.M))


_EQ = None


def equivalent():
    """equivalent_mutants.csv: {function: {(address, mutant word): reason}} (accepted() then says which hold)."""
    global _EQ
    if _EQ is None:
        import csv
        _EQ = {}
        for r in csv.DictReader(open(os.path.join(HERE, '..', '..', 'rust', 'docs', 'function-index', 'equivalent_mutants.csv'),
                                     encoding='utf-8')):
            a, m = r['mutant'].split(':')
            _EQ.setdefault(int(r['function'], 16), {})[(int(a, 16), int(m, 16))] = r['reason'].strip()
    return _EQ


def index(rn):
    """Every function's size (functions.csv), and the `flat` ones with a spec of their own (no `at` / `enter`)."""
    import csv
    idx = os.path.join(HERE, '..', '..', 'rust', 'docs', 'function-index')
    size = {int(r['address'], 16): int(r['size'] or 0) for r in csv.DictReader(open(os.path.join(idx, 'functions.csv'), encoding='utf-8'))}
    cov = csv.DictReader(open(os.path.join(idx, 'coverage.csv'), encoding='utf-8'))
    # `flat` once #4845 is in; before it, the same rule: no conditional branch and every instruction ran.
    fl = [int(r['address'], 16) for r in cov if r['verdict'] == 'flat' or
          (r['verdict'] == 'strong' and r['branches'] == '0' and r['ran'] == r['instructions'])]
    return size, sorted(a for a in fl if a in rn.SPECS and a in size and rn.SPECS[a].get('at', a) == a
                        and 'enter' not in rn.SPECS[a])


def stamp(rn, fn):
    """`checker <hash> spec <hash>`: what a mutation line passed under, as a proof line has them (audit 3 M2)."""
    import proved
    return f'checker {proved.checker_hash()} spec {rn.spec_hash(fn)}'


MUTCSV = os.path.join(HERE, '..', '..', 'rust', 'docs', 'function-index', 'mutation_flat.csv')
COLS = ('address', 'result', 'killed', 'mutants', 'faulted', 'equivalent', 'note', 'checker', 'spec')


def csv_line(line):
    """A MUT line as mutation_flat.csv's fields, or None."""
    m = re.match(r'MUT ([0-9A-F]{8}): (pass|fail) (\d+)/(\d+) killed \(.*?\), (\d+) faulted, (\d+) equivalent of \d+'
                 r'(?: \((sampled: \d+ of them tried)\))?; [\d.]+ s(?:; checker (\w+) spec (\w+))?$', line)
    if m:
        return dict(zip(COLS, tuple(x or '' for x in m.groups())))
    # fail lines, and `weak break test: ...` (too few working instructions take a planted mistake): a fail, its text the note
    m = re.match(r'MUT ([0-9A-F]{8}): (?:fail |(?=weak break test: ))(.*?)(?:; [\d.]+ s)?$', line)
    return dict(zip(COLS, (m.group(1), 'fail', '', '', '', '', m.group(2).replace(',', ';'), '', ''))) if m else None


def write_csv(outs, path=MUTCSV):
    """mutation_flat.csv with each output's MUT lines in (a later line for a row replaces the one before)."""
    import csv
    rows = {r['address']: r for r in (csv.DictReader(open(path, encoding='utf-8')) if os.path.exists(path) else ())}
    for o in outs:
        for l in open(o, encoding='utf-8', errors='replace').read().splitlines():
            r = csv_line(l.strip())
            if r:
                rows[r['address']] = r
    with open(path, 'w', encoding='utf-8', newline='') as f:
        w = csv.DictWriter(f, COLS, restval='', extrasaction='ignore', lineterminator='\n')
        w.writeheader()
        w.writerows(rows[a] for a in sorted(rows))
    print(f'{path}: {len(rows)} rows')


def main():
    args = sys.argv[1:]
    if args[:1] == ['csv']:
        return write_csv(args[1:])
    # checker audit 2 M10: MUT_SEED (a gate passes its id) picks a different sample each gate; --seed overrides it
    n_max, seed, pick = 30, int(os.environ.get('MUT_SEED') or 1), None
    while args and args[0].startswith('--'):
        k, v = args[0], args[1]
        args = args[2:]
        n_max, seed, pick = (int(v), seed, pick) if k == '--max' else (n_max, int(v), pick) if k == '--seed' else (n_max, seed, int(v))
    # The standard run's settings (the gate's), before renderready_native reads them at import.
    os.environ.update({'RR_TOPUP': '10', 'RR_FAILFAST': '1', 'RR_NOCACHE': '1'})
    sys.path.insert(0, os.path.join(HERE, 'checks'))
    import renderready_native as rn
    size, flat = index(rn)
    if pick:
        for a in sorted(random.Random(seed).sample(flat, pick)):
            print(f'{a:08X}')
        return
    image = open(os.environ['GTA4_IMAGE'], 'rb').read()
    for a in args:
        fn = int(a, 16)
        mutate(rn, fn, size[fn], image, n_max, seed)


def selftest():
    assert mutants(0x7C632214) == [(0x7C632050, 'op swap')]                        # add r3,r3,r4 -> subf
    assert (0x7C641850, 'sources swapped') in mutants(0x7C632050)                  # subf r3,r3,r4 -> subf r3,r4,r3
    assert {m for m, _ in mutants(0x80630008)} == {0x8063000C, 0x80630004, 0xA0630008}   # lwz r3,8(r3)
    assert (NOP, 'store dropped') in mutants(0x90830000)                           # stw r4,0(r3)
    assert mutants(0x9421FFA0) == [] and mutants(0xFBE1FFF8) == [] and mutants(0x7D8802A6) == []   # stwu r1 / std r31,-8(r1) / mflr r12
    assert mutants(0x7C832378) == []                                               # mr r3,r4
    assert (0x7C641B78, 'sign extension dropped') in mutants(0x7C640774)           # extsb r4,r3 -> mr r4,r3
    assert {m for m, _ in mutants(0x5463103A)} >= {0x5463183A, 0x5463083A}         # rlwinm r3,r3,2,0,29: shift 3 / 1
    assert (0xFC21102A ^ (21 ^ 20) << 1, 'float op swap') in mutants(0xFC21102A)   # fadd f1,f1,f2 -> fsub
    assert mutants(0x48000010) == [] and mutants(0x4E800020) == []                 # b / blr
    assert {m for m, _ in mutants(0x2C030005)} == {0x2C030006, 0x2C030004, 0x28030005}   # cmpwi r3,5: 6 / 4 / cmplwi
    assert mutants(0x7C032000) == [(0x7C032040, 'compare signedness')]             # cmpw r3,r4 -> cmplw
    assert (0xFC2410EE, 'fsel selector swapped') in mutants(0xFC23112E)            # fsel f1,f3,f4,f2 -> fsel f1,f4,f3,f2 (A=3 C=4 swapped)
    for w in (0x7C632214, 0x80630008, 0x90830000, 0x5463103A, 0xE8630010, 0xF8830008, 0xFC21102A, 0x7C632050):
        assert all(m != w for m, _ in mutants(w)), hex(w)
    assert missed('82000000: 99/100 cases match (...)') and not missed('82000000: 0/0 cases match (...; short: 0 of 100)')
    assert not missed('82000000: 100/100 cases match\n82000000: error KeyError()')
    assert fault_drop('82000000: 0/0 cases match (1 dropped: the exe faulted; 0 calls made)')
    assert fault_drop('82000000: 0/0 cases match (0 compared of 1 drawn, 1 dropped: the exe faulted; 0 calls made)')
    assert not fault_drop('82000000: 0/0 cases match (1 dropped: the exe faulted, 1 Stalled; 0 calls made)')
    assert not fault_drop('82000000: 1/1 cases match (0 dropped: the exe faulted; 1 calls made)')
    assert csv_line('MUT 82000000: pass 3/3 killed (3 seed 1, 0 seeds 11-26, 0 by a fault on a case the exe ran clean), '
                    '0 faulted, 1 equivalent of 9; 12.5 s; checker c1 spec s1') == dict(zip(COLS, (
        '82000000', 'pass', '3', '3', '0', '1', '', 'c1', 's1')))
    assert csv_line('MUT 82000000: pass 3/3 killed (x), 0 faulted, 0 equivalent of 3; 1.0 s')['checker'] == ''   # before M2
    # checker audit 4: #4970's two line shapes. A sampled pass is a pass (and a sampled fail a fail); a weak line a fail.
    assert csv_line('MUT 82000000: pass 30/30 killed (30 seed 1, 0 seeds 11-26, 0 by a fault on a case the exe ran clean), '
                    '0 faulted, 0 equivalent of 120 (sampled: 30 of them tried); 9.0 s; checker c1 spec s1') == dict(zip(COLS, (
        '82000000', 'pass', '30', '30', '0', '0', 'sampled: 30 of them tried', 'c1', 's1')))
    assert csv_line('MUT 82000000: fail 29/30 killed (x), 0 faulted, 0 equivalent of 120 (sampled: 30 of them tried); '
                    '9.0 s; checker c1 spec s1')['result'] == 'fail'
    assert csv_line('MUT 82000000: weak break test: planted mistakes on 4 of its 9 working instructions, under half '
                    '(no mutant run); 0.1 s') == dict(zip(COLS, ('82000000', 'fail', '', '', '', '', 'weak break test: planted '
                    'mistakes on 4 of its 9 working instructions; under half (no mutant run)', '', '')))
    assert csv_line('MUT 82000000: fail no mutants (nothing in it this tool changes: calls, branches, VMX only)')['note'] == \
        'no mutants (nothing in it this tool changes: calls; branches; VMX only)'
    import tempfile, shutil, csv
    t = tempfile.mkdtemp(prefix='muttest')
    try:   # write_csv: an old line (no hashes) kept, a row's later MUT line replaces its earlier one
        mc, out = os.path.join(t, 'm.csv'), os.path.join(t, 'out.txt')
        open(mc, 'w').write('address,result,killed,mutants,faulted,equivalent,note\n82000010,pass,3,3,0,0,\n82000020,pass,1,1,0,0,\n'
                            '82000030,pass,1,1,0,0,\n')
        open(out, 'w').write('MUT 82000020: fail baseline red (x); 1.0 s\nMUT 82000020: pass 2/2 killed (2 seed 1), 0 faulted, '
                             '0 equivalent of 2; 1.0 s; checker c spec s\n'
                             'MUT 82000030: weak break test: planted mistakes on 1 of its 3 working instructions, under half '
                             '(no mutant run); 0.1 s\n')   # an old pass, now weak: the pass must not stay
        with redirect_stdout(io.StringIO()):
            write_csv([out], mc)
        assert [(r['address'], r['result'], r['spec']) for r in csv.DictReader(open(mc))] == [
            ('82000010', 'pass', ''), ('82000020', 'pass', 's'), ('82000030', 'fail', '')]
    finally:
        shutil.rmtree(t, ignore_errors=True)
    # checker audit 3 M3 / M4 on a made-up image: the floor, and which equivalent_mutants.csv lines hold
    import mutequiv
    def img(words):
        b = bytearray(0x200000)
        for n, x in enumerate(words):
            b[0x140000 + 4 * n:0x140004 + 4 * n] = x.to_bytes(4, 'big')
        return bytes(b)
    fn = 0x82140000
    im = img([0x7D8802A6, 0x80630008, 0x7C832378, 0x48000009, 0x4E800020])   # mflr; lwz r3,8(r3); mr r3,r4; bl; blr
    assert reach(im, fn, 20, candidates(im, fn, 20)) == (1, 2)                  # mflr and branches are not working ones
    im2 = img([0x7C832378, 0x7C832378, 0x80630008, 0x4E800020])
    assert reach(im2, fn, 16, candidates(im2, fn, 16)) == (1, 3)                 # 1 of 3: under half, weak
    # checker audit 4 L7: the floor after the equivalent ones are out, and every candidate tried up to ALL_UNDER
    im3 = img([0x80630008, 0x5463103E, 0x4E800020])                              # lwz r3,8(r3); rotlwi r3,r3,2; blr
    c3 = candidates(im3, fn, 12)
    assert reach(im3, fn, 12, c3) == (2, 2)
    assert reach(im3, fn, 12, c3, {(c[0], c[2]) for c in c3 if c[0] == fn + 4}) == (1, 2)   # all of one's are equivalent
    assert reach(im3, fn, 12, c3, {(c3[-1][0], c3[-1][2])}) == (2, 2)            # one of its several: still covered
    many = [(fn + 4 * k, 0, k + 1, 'x') for k in range(ALL_UNDER + 1)]
    assert picked(many[:ALL_UNDER], 30, 1, fn) == many[:ALL_UNDER]               # 200: all of them, whatever --max
    assert picked(many[:31], 30, 7, fn) == many[:31]
    over = picked(many, 30, 1, fn)
    assert len(over) == 30 and set(over) < set(many) and over == picked(many, 30, 1, fn) != picked(many, 30, 2, fn)
    eqi, eqn = img([0x88630000, 0x5463103E, 0x4E800020]), img([0x80630000, 0x5463103E, 0x4E800020])   # lbz / lwz; rotlwi r3,r3,2
    assert accepted(mutequiv.Machine(eqi), fn, 12, fn + 4, 0x5463103C, 'static: same result', {}) == ''
    assert accepted(mutequiv.Machine(eqn), fn, 12, fn + 4, 0x5463103C, 'static: same result', {})        # typed, not shown
    hand = lambda why: accepted(None, fn, 12, fn + 4, 0x5463103C, why, {})
    class _Rn:                                           # audit 5 L2: a default_nan spec's setting ends with its check
        @staticmethod
        def main():
            import ppcrun
            ppcrun.DEFAULT_NAN = True
            sys.exit(0)
    import ppcrun
    assert _check(_Rn, fn, None, {}) == (0, '') and ppcrun.DEFAULT_NAN is False
    assert hand('r3 is from the lbz at 0x82140000: bits 0-1 are 0 after the rotation')   # audit 5 M14: never on its word
    assert hand('r3 is a byte, so the low bits are 0') and hand('0x82140004 changes nothing')
    if os.environ.get('GTA4_IMAGE'):
        image = open(os.environ['GTA4_IMAGE'], 'rb').read()
        for fn, on in equivalent().items():                 # every listed mutant is one this tool makes
            for a, m in on:
                w = int.from_bytes(image[a - 0x82000000:a - 0x82000000 + 4], 'big')
                assert m in {x for x, _ in mutants(w)}, f'equivalent_mutants.csv: {a:08X}:{m:08X} is no mutant of {w:08X}'
        import ppcguest
        sys.path.insert(0, os.path.join(HERE, 'checks'))
        g = ppcguest.Guest()
        a = 0x82140060
        g.write(a, (0x60000000).to_bytes(4, 'big'))
        g._snap = {n: bytes(p) for n, p in g.ram.items()}
        g.write(a, bytes(4))
        g.reset()
        assert g.r32(a) == 0x60000000, 'a patch survives reset()'
    print('mutate.py self-test: ok')


if __name__ == '__main__':
    main() if len(sys.argv) > 1 else selftest()
