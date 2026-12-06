#!/usr/bin/env python3
# The traced key for the console's square-root estimate (magpie's ruling, 2026-11-23, the estimate audit).
#
# Our ports take plain 1 / sqrt where the exe takes the console's estimate (vrsqrtefp, or frsqrte for the FPU) and
# its Newton steps. The exe side keeps the console's estimate (vmxpatch's vrsqrtefp, gatepoints.frsqrte): it is the
# reference. The key bounds each case by the difference the estimate makes in that case, traced, never a fixed
# tolerance:
#
# - Twin run. Each case is run on the exe twice: once as it is (c, the console), once with every listed estimate
#   site's refined result (the instruction that ends its Newton steps) replaced by plain 1 / sqrt of the value the
#   estimate was taken of (p, "plain"). The second run carries the estimate's difference through the exe's own
#   expression for every word, in the exe's own order and roundings, from the case's own x. So for each word
#   |c - p| is that case's predicted difference.
# (magpie approved this form 2026-11-23: the exe's own order and roundings carry the difference, no hand propagation.)
# - A float word of ours matches when it is within |c - p| + 1 ulp (of the larger of c and p) of c. A word where c
#   and p agree must be c's exactly.
# - NaN and infinity must equal c exactly, sign and payload (the default_nan precedent), whatever p gives.
# - Any other word (integer, flag, count, call, address) must equal c. The exception is a flip: c and p differ (the
#   trace says the estimate alone moves it) and ours equals p. That is the flip-bound
#   precedent.
# - Every summary says how many float words the estimate moved, how many of ours equal p exactly and the largest
#   |ours - p| in ulp: a faithful plain rewrite mostly hits p exactly, so a drift that still passes points at a
#   different operation order on our side and is looked into.
# - The site list names every estimate the row reaches, nested callees included (a missing one makes c == p there,
#   so its cases miss: safe, but listed in full).
# - Bare ppcrun scripts get the vector unit's flush (ppcguest's, non-Java mode: a denormal lane read or made is a
#   zero of its sign) when they install the key, so they are console-exact as the RR harness is. When the spec names the decision's compare (`decisions`), the log gives the compare's distance from
#   its plane (|a - b| on the console) and the bound (the traced change in a - b, + 1 ulp). Each flip is logged per
#   case. Every other difference is a miss.
#
# A spec using this lists its sites: (estimate address, end-of-Newton address, kind); a raw estimate (no Newton step,
# its result used as it is) has end == estimate. kind is 'v' (a vector lane:
# vrsqrtefp, ours f32 1.0 / x.sqrt()), 's' (frsqrte on a single, ours f32) or 'd' (frsqrte on a double, ours f64).
# Kinds 'l' and 'e' are the vector unit's log2 and 2^x estimates (vlogefp, vexptefp; magpie 2026-12-04, as for
# vrsqrtefp): ours plain log2 / exp2, the exe's run at the site the console's estimate (vmx_estimates, Xenia's tables
# read from a retail console; an unlisted site keeps the harness's exact stand-in). They have no Newton steps, so
# their end is the estimate itself.
# The guard the exe keeps (an estimate equal to +inf taken as 0, vcmpeqfp / vsel) stays in our code: plain gives
# 0 there too (1 / sqrt(0) is +inf, guarded to 0). The spec also says which expression the bound is carried through:
# with the twin run that is the exe's own code between the site and the word.
import math, os, re, struct, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import vmx_estimates

KINDS = ('v', 's', 'd', 'l', 'e')
VECTOR = ('v', 'l', 'e')     # kinds whose site is a vector instruction (four lanes)
MNEMONICS = {'v': ('vrsqrtefp', 'vrsqrtefp128'), 's': ('frsqrte', 'frsqrte.'), 'd': ('frsqrte', 'frsqrte.'),
             'l': ('vlogefp', 'vlogefp128'), 'e': ('vexptefp', 'vexptefp128')}
CONSOLE = {'l': vmx_estimates.vlogefp, 'e': vmx_estimates.vexptefp}   # lane bits -> lane bits


def f32(v):
    try:
        return struct.unpack('>f', struct.pack('>f', v))[0]
    except OverflowError:
        return math.copysign(math.inf, v)


def ulp32(v):
    """One unit in the last place of single `v` (the gap to the next float away from zero); 0's is the smallest
    denormal."""
    v = abs(f32(v))
    if math.isinf(v) or math.isnan(v):
        return math.inf
    b = struct.unpack('>I', struct.pack('>f', v))[0]
    if b >= 0x7F7FFFFF:
        return v - struct.unpack('>f', struct.pack('>I', b - 1))[0]
    return struct.unpack('>f', struct.pack('>I', b + 1))[0] - v


def ulp64(v):
    v = abs(v)
    if math.isinf(v) or math.isnan(v):
        return math.inf
    return math.ulp(v)


def plain(x, kind, guard=True):
    """Our side: 1 / sqrt(x) as the port computes it (kind 'v'/'s': the square root rounded to single, then the
    divide; 'd': in double). With `guard`, +inf (x = 0) is taken as 0, as the exe's guard does. Kind 'l': log2(x)
    rounded to single (0 gives -inf, below 0 a NaN); 'e': 2^x rounded to single. A NaN comes back as it is."""
    if kind == 'l':
        x = f32(x)
        if math.isnan(x) or x < 0:
            return x if math.isnan(x) else math.nan
        return -math.inf if x == 0 else math.inf if math.isinf(x) else f32(math.log2(x))
    if kind == 'e':
        x = f32(x)
        if math.isnan(x) or math.isinf(x):
            return x if math.isnan(x) or x > 0 else 0.0
        return f32(2.0 ** x) if x < 1024 else math.inf
    if kind == 'd':
        if x < 0 or math.isnan(x):
            return math.nan
        if x == 0:
            y = math.inf
        elif math.isinf(x):
            y = 0.0
        else:
            y = 1.0 / math.sqrt(x)
    else:
        x = f32(x)
        if x < 0 or math.isnan(x):
            return math.nan
        if x == 0:
            y = math.inf
        elif math.isinf(x):
            y = 0.0
        else:
            y = f32(1.0 / f32(math.sqrt(x)))
    return 0.0 if guard and y == math.inf else y


class Sites:
    """The estimate sites of one function: [(estimate address, end address, kind)], plus `decisions`, the compares
    whose operands the flip log reports (fcmpu / fcmpo addresses)."""

    def __init__(self, sites, decisions=(), guard=True):
        for s in sites:
            assert s[2] in KINDS, s
        self.sites, self.decisions, self.guard = list(sites), list(decisions), guard
        self.seen = []   # per run: (address, operands) of each named decision, in order
        self.cases = None   # with case(): one such list per case

    def twin(self, x, patches, mode):
        """`patches` (ppcrun's address -> function, vmxpatch's) for one run: mode 'c' as given (only the named
        decisions recorded), mode 'p' with each site's end replaced by plain. Returns a new dict."""
        import vmxpatch
        out = dict(patches)
        held = {}
        for est, end, kind in self.sites:
            m, o = vmxpatch.decode(x, est)
            src = vmxpatch.num(o[1])
            assert m in MNEMONICS[kind], (hex(est), m)
            run_est = out.get(est)
            if kind in CONSOLE:
                # The console's estimate at a listed site (the reference run).
                d_ = vmxpatch.num(o[0])
                run_est = lambda xx, d_=d_, src=src, f=CONSOLE[kind]: vmxpatch.setw(d_, [f(w) for w in vmxpatch.words(src)])

            def at_est(xx, est=est, src=src, kind=kind, run_est=run_est):
                held[est] = list(vmxpatch.floats(src)) if kind in VECTOR else xx.freg(src)
                if run_est:
                    run_est(xx)
                else:
                    xx._step(est)
            out[est] = at_est
            if mode != 'p':
                continue
            em, eo = vmxpatch.decode(x, end)
            dst = vmxpatch.num(eo[0].lstrip('f'))
            # A raw estimate (no Newton step, end == the estimate): its own result replaced, after it is recorded.
            run_end = out[est] if end == est else out.get(end)

            def at_end(xx, est=est, end=end, dst=dst, kind=kind, run_end=run_end):
                if run_end:
                    run_end(xx)
                else:
                    xx._step(end)
                n = held[est]
                if kind in VECTOR:
                    vmxpatch.setf(dst, [plain(v, kind, self.guard) for v in n])
                else:
                    xx.setf(dst, plain(n, kind, self.guard))
            out[end] = at_end
        for a in self.decisions:
            m, o = vmxpatch.decode(x, a)
            if m.startswith('fctiw'):
                # A cut to an integer: its plane is the integer boundary (b None).
                ra, rb = vmxpatch.num(o[1].lstrip('f')), None
            else:
                assert m.startswith('fcmp'), (hex(a), m)
                ra, rb = vmxpatch.num(o[1].lstrip('f')), vmxpatch.num(o[2].lstrip('f'))
            run = out.get(a)

            def at_cmp(xx, a=a, ra=ra, rb=rb, run=run):
                (self.cases[-1] if self.cases else self.seen).append((a, xx.freg(ra), None if rb is None else xx.freg(rb)))
                if run:
                    run(xx)
                else:
                    xx._step(a)
            out[a] = at_cmp
        return out


def word_match(c, p, ours, is_float, single=True):
    """One word: 'exact', 'keyed' (a float within |c - p| + 1 ulp of c), 'flip' (c != p and ours == p) or 'miss'.
    c, p and ours are the words' values (floats for a float word)."""
    fmt = '>f' if single else '>d'
    if is_float and isinstance(c, float):
        # NaN and infinity: the console's exactly, sign and payload (the default_nan precedent).
        if not all(math.isfinite(v) for v in (c, p, ours)):
            return 'exact' if struct.pack(fmt, c) == struct.pack(fmt, ours) else 'miss'
    if ours == c:
        return 'exact'
    if is_float and all(math.isfinite(v) for v in (c, p, ours)):
        u = ulp32 if single else ulp64
        if abs(ours - c) <= abs(c - p) + u(max(abs(c), abs(p))):
            return 'keyed'
    if c != p and ours == p:
        return 'flip'
    return 'miss'


def flip_line(case, seen_c, seen_p):
    """The flip's log line: the first named decision whose outcome differs between the console and plain runs, its
    distance from the plane on the console (|a - b|) and the traced bound (|(a - b)c - (a - b)p| + 1 ulp)."""
    for (ac, a1, b1), (ap, a2, b2) in zip(seen_c, seen_p):
        if ac != ap:
            break
        if b1 is None:
            # fctiw(z): the plane is the integer the two cuts fall either side of (toward zero for fctiwz).
            if not (math.isfinite(a1) and math.isfinite(a2)) or math.trunc(a1) == math.trunc(a2):
                continue
            edge = max(math.trunc(a1), math.trunc(a2)) if a1 > 0 or a2 > 0 else min(math.trunc(a1), math.trunc(a2))
            d, bound = abs(a1 - edge), abs(a1 - a2) + ulp64(max(abs(a1), abs(a2)))
            return f'flip case {case}: {ac:08X} cut {a1:.9g} vs {a2:.9g}, distance {d:.9g} from {edge} bound {bound:.9g}' + ('' if d <= bound else ' OUTSIDE')
        if (a1 < b1, a1 > b1) != (a2 < b2, a2 > b2):
            d, bound = abs(a1 - b1), abs((a1 - b1) - (a2 - b2)) + ulp64(max(abs(a1 - b1), abs(a2 - b2)))
            return f'flip case {case}: {ac:08X} distance {d:.9g} bound {bound:.9g}' + ('' if d <= bound else ' OUTSIDE')
    return f'flip case {case}: estimate alone (plain run gives ours; no named decision differed)'


# ---- the twin run for a whole check script (its exe side made twice, once per mode) ----
_ACTIVE = {'mode': None, 'sites': None}
_TWINS = {}


def vmx_flush():
    """The vector unit's non-Java mode for vmxpatch, as ppcguest sets it (magpie 2026-11-23): a denormal lane read or
    made is a zero of its sign. Once per process; nothing when ppcguest (which does the same) is loaded."""
    import sys
    import vmxpatch
    if 'ppcguest' in sys.modules or getattr(vmxpatch, '_estkey_flush', False):
        return
    flush = lambda w: w & 0x80000000 if w & 0x7F800000 == 0 else w
    floats, setf = vmxpatch.floats, vmxpatch.setf
    vmxpatch.floats = lambda n: struct.unpack('>4f', struct.pack('>4I', *map(flush, vmxpatch.words(n))))
    vmxpatch.setf = lambda n, f: (setf(n, f), vmxpatch.setw(n, map(flush, vmxpatch.words(n))))
    vmxpatch._estkey_flush = True


def install(sites):
    """Make every ppcrun Xex.call in this process take `sites` (a Sites) in the current mode (see `mode`): a check
    script calls this once, then makes its exe side under mode('c') and again under mode('p')."""
    import ppcrun
    _ACTIVE['sites'] = sites
    vmx_flush()
    if getattr(ppcrun.Xex.call, '_estkey', False):
        return
    orig = ppcrun.Xex.call

    def call(self, fn, *args, patches=None, **kw):
        m, s = _ACTIVE['mode'], _ACTIVE['sites']
        if m and s:
            base = patches or {}
            key = (id(self), id(base), m)
            t = _TWINS.get(key)
            if t is None or t[0] is not base:
                t = _TWINS[key] = (base, s.twin(self, base, m))
            patches = t[1]
        return orig(self, fn, *args, patches=patches, **kw)
    call._estkey = True
    ppcrun.Xex.call = call


class mode:
    """with estkey.mode('p'): ... runs the exe side with the sites' results plain ('c': as the console)."""

    def __init__(self, m):
        self.m = m

    def __enter__(self):
        self.prev, _ACTIVE['mode'] = _ACTIVE['mode'], self.m
        if _ACTIVE['sites'] is not None:
            _ACTIVE['sites'].seen.clear()
        return self

    def __exit__(self, *a):
        _ACTIVE['mode'] = self.prev


def case():
    """A check script's gen calls this at the start of each case, so each case's named decisions are kept apart."""
    s = _ACTIVE['sites']
    if s is not None and s.cases is not None:
        s.cases.append([])


STANDARD = [(1, 2000)] + [(s, 125) for s in range(11, 27)]


def cargo_ours(example, crate='gta4-data'):
    """ours(lines) for standard(): the case runner `example` fed the lines, its answer lines back. EST_BIN=<dir> runs
    an already built <dir>/<example>(.exe) instead of cargo."""
    import os, subprocess

    def ours(lines):
        d = os.environ.get('EST_BIN')
        exe = os.path.join(d, example + ('.exe' if os.name == 'nt' else '')) if d else None
        cmd = [exe] if exe else ['cargo', 'run', '-q', '--release', '-p', crate, '--example', example]
        rust = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', 'rust')
        r = subprocess.run(cmd, cwd=rust, input='\n'.join(lines) + '\n', capture_output=True, text=True)
        if r.returncode:
            print(r.stderr[-2000:])
        return r.stdout.splitlines()
    return ours


def standard(name, sites, gen, ours, seeds=STANDARD):
    """The standard run of a ppcrun check script with the estimate key. gen(rng, n) makes n cases from `rng` and
    returns (lines for ours, the exe's answers), calling case() at each case's start; it is run once as the console
    and once plain, from the same seed. ours(lines) returns our answers. A case whose input line differs between the
    two runs (the plain run drew differently after a flip) is compared with the console's answer alone. Prints the
    misses, the keyed count and each flip; returns the exit code."""
    import os, random
    if os.environ.get('EST_SEED1'):
        seeds = seeds[:1]      # EST_SEED1=1: seed 1 alone (its coverage measured with PPCRUN_COVERAGE)
    install(sites)
    lines, want_c, want_p, seen_c, seen_p, label = [], [], [], [], [], []
    for seed, n in seeds:
        res = {}
        for m in 'cp':
            sites.cases = []
            with mode(m):
                l_, w_ = gen(random.Random(seed), n)
            res[m] = (list(l_), list(w_), sites.cases if len(sites.cases) == len(w_) else [[] for _ in w_])
        (lc, wc, sc), (lp, wp, sp) = res['c'], res['p']
        for i in range(len(wc)):
            lines.append(lc[i])
            want_c.append(wc[i])
            want_p.append(wp[i] if i < len(lp) and lp[i] == lc[i] else None)
            seen_c.append(sc[i])
            seen_p.append(sp[i] if i < len(sp) else [])
            label.append(f'{i} [seed {seed}]')
    sites.cases = None
    got = ours(lines)
    if len(got) != len(lines):
        print(f'{name}: ours gave {len(got)} answers for {len(lines)}')
        return 1
    st = {}
    bad, keyed, flips = compare(want_c, want_p, got, lambda i: label[i], seen_c, seen_p, st)
    for f in flips:
        print('  ' + f)
    for i in bad[:5]:
        print(f'  case {label[i]}: {lines[i][:200]}\n    exe   {want_c[i][:400]}\n    plain {(want_p[i] or "-")[:400]}\n'
              f'    ours  {got[i][:400]}')
    outside = sum('OUTSIDE' in f for f in flips)
    print(f'{name}: {len(lines) - len(bad) - outside}/{len(lines)} cases match ({keyed} keyed by the estimate key, '
          f'{len(flips)} flips{f", {outside} OUTSIDE their bound" if outside else ""}; seed 1 x 2000 + seeds 11..26 x 125)')
    print(f'  {name}: {stats_line(st)}')
    return 1 if bad or outside else 0


def compare(want_c, want_p, got, label=lambda i: str(i), seen_c=None, seen_p=None, stats=None):
    """Each answer line of ours against the console's and the plain run's (text_match). Returns (bad indices, keyed
    count, flip lines). seen_c / seen_p: per case, the named decisions each run reached (for the flip log)."""
    bad, keyed, flips = [], 0, []
    for i, g in enumerate(got):
        c = want_c[i]
        p = want_p[i] if want_p is not None and i < len(want_p) else None
        if p is None:
            if g != c:
                bad.append(i)
            continue
        k = text_match(c, p, g, stats)
        if k == 'exact':
            continue
        if k == 'keyed':
            keyed += 1
        elif k == 'flip':
            flips.append(flip_line(label(i), seen_c[i] if seen_c else [], seen_p[i] if seen_p else []))
        else:
            bad.append(i)
    return bad, keyed, flips


def guest_hooks(g, sites, mode, decisions=(), seen=None):
    """The twin run on ppcguest (the RR harness): hooks on `g` for the sites [(estimate, end, kind)]. The estimate's
    input is kept when the exe reaches it; in mode 'p', once the end instruction has run (the hook on the word after
    it, which the Newton steps run straight into), its destination becomes plain 1 / sqrt (log2, 2^x) of that input.
    A log2 / 2^x site runs the console's estimate in both modes (the guest's op for that word). With
    `seen` (a list), each named decision's operands are appended there as the exe reaches it ((address, a, b);
    b None for an fctiw cut)."""
    import vmxpatch
    held = {}

    def lanes(words):
        return list(struct.unpack('>4f', struct.pack('>4I', *[w & 0xFFFFFFFF for w in words])))

    for est, end, kind in sites:
        m, o = vmxpatch.decode(g, est)
        src = vmxpatch.num(o[1].lstrip('f'))
        assert m in MNEMONICS[kind], (hex(est), m)
        if kind in CONSOLE:
            # The console's estimate at a listed site (the reference run): the guest's decoded op for this word.
            d_ = vmxpatch.num(o[0])
            g._vcache[(est, g.r32(est))] = (lambda x, d_=d_, src=src, f=CONSOLE[kind]:
                                             vmxpatch.setw(d_, [f(w) for w in vmxpatch.words(src)]))

        def at_est(r, est=est, src=src, kind=kind, prev=g.hooks.get(est)):
            held[est] = lanes(r.vr[src]) if kind in VECTOR else r.fpr[src]
            return prev(r) if prev else False
        g.hook(est, at_est)
        if mode != 'p':
            continue
        em, eo = vmxpatch.decode(g, end)
        dst = vmxpatch.num(eo[0].lstrip('f'))

        def after(r, est=est, dst=dst, kind=kind, prev=g.hooks.get(end + 4)):
            n = held.pop(est, None)
            if n is not None:
                if kind in VECTOR:
                    r.vr[dst] = list(struct.unpack('>4I', struct.pack('>4f', *[f32(plain(v, kind)) for v in n])))
                else:
                    r.fpr[dst] = plain(n, kind)
            return prev(r) if prev else False
        g.hook(end + 4, after)
    for a in decisions:
        m, o = vmxpatch.decode(g, a)
        ra = vmxpatch.num(o[1].lstrip('f'))
        rb = None if m.startswith('fctiw') else vmxpatch.num(o[2].lstrip('f'))

        def at_cmp(r, a=a, ra=ra, rb=rb, prev=g.hooks.get(a)):
            if seen is not None:
                seen.append((a, r.fpr[ra], None if rb is None else r.fpr[rb]))
            return prev(r) if prev else False
        g.hook(a, at_cmp)


_TOK = re.compile(r'[0-9a-f]+|[^0-9a-f]+')


def _float(t):
    """An 8-digit word as a single, else None (a shorter or longer word is an integer, an address or a count)."""
    return struct.unpack('>f', struct.pack('>I', int(t, 16)))[0] if len(t) == 8 else None


def text_match(c, p, ours, stats=None):
    """A whole answer text (the RR harness's log of calls, writes and result; a check script's answer line) against
    the console's (c) and the plain run's (p), word by word: 'exact' (ours is c), 'keyed', 'flip' or 'miss'.
    - A word where c and p agree must be c's exactly.
    - A float word where c and p differ, both finite: ours is p's, or within |c - p| + 1 ulp of c ('keyed').
    - An integer word (not 8 digits) where c and p differ: ours is p's ('flip': the estimate moved a decision).
    - NaN and infinity: wherever c, p or ours has one in a word, ours must be c's exactly (sign and payload).
    - c and p of different shape (a call or word more or fewer): ours must be p exactly ('flip').
    stats (a dict), when given, gathers for the run summary: 'words' (float words c and p differ in), 'eq_p' (of those,
    ours exactly p's), 'eq_c' (ours exactly c's), 'ulp_p' (the largest |ours - p| in ulp of p there)."""
    tc, tp, to = _TOK.findall(c), _TOK.findall(p), _TOK.findall(ours)
    if len(tc) != len(tp) or any(a != b for a, b in zip(tc, tp) if a[0] not in '0123456789abcdef'):
        return 'exact' if ours == c else 'flip' if ours == p else 'miss'
    if len(to) != len(tc):
        return 'miss'
    kind = 'exact'
    for a, b, o in zip(tc, tp, to):
        if a[0] not in '0123456789abcdef' or a == b:
            if o != a:
                return 'miss'
            continue
        fa, fb, fo = _float(a), _float(b), _float(o)
        if fa is None or fb is None or fo is None:
            if o == a:
                continue
            if o == b:
                kind = 'flip'          # an integer the estimate moved (a decision, a count)
                continue
            return 'miss'
        if not all(math.isfinite(v) for v in (fa, fb, fo)):
            if o != a:
                return 'miss'          # NaN / inf: the console's exactly
            continue
        if stats is not None:
            stats['words'] = stats.get('words', 0) + 1
            stats['eq_p'] = stats.get('eq_p', 0) + (o == b)
            stats['eq_c'] = stats.get('eq_c', 0) + (o == a)
            stats['ulp_p'] = max(stats.get('ulp_p', 0.0), abs(fo - fb) / ulp32(fb))
        if o == a:
            continue
        if word_match(fa, fb, fo, True) in ('exact', 'keyed'):
            kind = 'keyed' if kind == 'exact' else kind
            continue
        return 'miss'
    return kind


_MEMTOK = re.compile(r'^([0-9a-f]{8})=([0-9a-f]+)$')


def normalize_mem(texts, byte_at):
    """The RR harness logs changed memory as runs of bytes ('40002400=3f7fffff80'), so the console's, the plain run's
    and ours can differ in shape where only some bytes changed. Each text's memory part (a ' | ' segment made only of
    such runs) is rewritten as aligned words, the same words for all of them (every word any of them changed), the
    bytes a text did not change taken from the case's starting memory (`byte_at(address)`)."""
    parts = [t.split(' | ') for t in texts]
    segs = set()
    for ps in parts:
        for k, seg in enumerate(ps):
            toks = seg.split()
            if toks and all(_MEMTOK.match(x) for x in toks):
                segs.add(k)
    if not segs:
        return list(texts)
    out = [list(ps) for ps in parts]
    for k in segs:
        maps = []
        for ps in parts:
            m = {}
            if k < len(ps):
                for x in ps[k].split():
                    mt = _MEMTOK.match(x)
                    if not mt:
                        continue
                    a, h = int(mt.group(1), 16), mt.group(2)
                    for j in range(len(h) // 2):
                        m[a + j] = int(h[2 * j:2 * j + 2], 16)
            maps.append(m)
        words = sorted({a & ~3 for m in maps for a in m})
        for ps, m in zip(out, maps):
            if k < len(ps):
                ps[k] = ' '.join(f'{w:08x}=' + ''.join(f'{m.get(w + j, byte_at(w + j)):02x}' for j in range(4)) for w in words)
    return [' | '.join(ps) for ps in out]


def stats_line(st):
    """The run summary's diagnostics (magpie 2026-11-23): how close ours is to the plain run where the estimate
    moved a float."""
    n = st.get('words', 0)
    if not n:
        return 'no float word moved by the estimate'
    return (f"{n} float words moved by the estimate: ours == plain in {st.get('eq_p', 0)}, == console in "
            f"{st.get('eq_c', 0)}, largest |ours - plain| {st.get('ulp_p', 0.0):.3g} ulp")


def _selftest():
    # plain: exact squares give exact answers; 2 gives the single rounding of 1 / f32(sqrt 2).
    assert plain(4.0, 'v') == 0.5 and plain(0.25, 's') == 2.0 and plain(4.0, 'd') == 0.5
    assert plain(2.0, 'v') == f32(1 / f32(math.sqrt(2.0))) == f32(0.70710677)
    assert plain(2.0, 'd') == 1 / math.sqrt(2.0)
    assert plain(0.0, 'v') == 0.0 and plain(0.0, 'v', guard=False) == math.inf
    assert plain(math.inf, 'v') == 0.0 and math.isnan(plain(-1.0, 'v')) and math.isnan(plain(math.nan, 'd'))
    # log2 / 2^x plain, and the console's estimates (a real Xbox 360's answers: log2 3 is 0x3FCB0000, 2^2 is 4).
    assert plain(8.0, 'l') == 3.0 and plain(0.0, 'l') == -math.inf and math.isnan(plain(-1.0, 'l'))
    assert plain(3.0, 'l') == f32(math.log2(3)) and plain(-3.0, 'e') == 0.125 and plain(-math.inf, 'e') == 0.0
    assert plain(200.0, 'e') == math.inf and plain(math.inf, 'l') == math.inf
    assert CONSOLE['l'](0x40400000) == 0x3FCB0000 and CONSOLE['e'](0x40000000) == 0x40800000
    # ulp32: 1.0's is 2^-23; the largest float's is 2^104.
    assert ulp32(1.0) == 2.0 ** -23 and ulp32(-1.0) == 2.0 ** -23 and ulp32(3.4028234663852886e38) == 2.0 ** 104
    # The console's unit factor for n = 2 (vrsqrtefp, one fused Newton step: e + (1 - n e e) e / 2) by hand.
    import vmxpatch
    e = vmxpatch.vrsqrtefp(2.0)
    yc = vmxpatch.fma(-vmxpatch.fma(2.0, f32(e * e), -1.0), f32(0.5 * e), e)
    yp = plain(2.0, 'v')
    # A unit lane 3 x y: c = f32(3 yc), p = f32(3 yp). Ours (3 yp) is keyed whatever the two differ by; a word 2 ulp
    # past the bound is a miss.
    c, p = f32(3 * yc), f32(3 * yp)
    assert word_match(c, p, p, True) in ('exact', 'keyed')
    assert word_match(c, p, c, True) == 'exact'
    over = f32(c + (abs(c - p) + 3 * ulp32(c)) * (1 if p >= c else -1))
    assert word_match(c, p, over, True) == 'miss'
    # Where the estimate changed nothing (c == p), 1 ulp is all there is.
    assert word_match(1.0, 1.0, 1.0 + 2.0 ** -23, True) == 'keyed'
    assert word_match(1.0, 1.0, 1.0 + 2.0 ** -22, True) == 'miss'
    # Integers: equal, a flip the trace predicts (c != p, ours == p), or a miss.
    assert word_match(3, 3, 3, False) == 'exact'
    assert word_match(3, 4, 4, False) == 'flip'
    assert word_match(3, 3, 4, False) == 'miss' and word_match(3, 4, 5, False) == 'miss'
    # NaN must be the same NaN; infinities must match exactly.
    assert word_match(math.nan, math.nan, math.nan, True) == 'exact'
    # NaN / inf: only the console's (the plain run's finite value is no excuse, nor its NaN).
    assert word_match(math.inf, 1.0, 1.0, True) == 'miss' and word_match(math.inf, math.inf, 1.0, True) == 'miss'
    assert word_match(1.0, math.nan, math.nan, True) == 'miss' and word_match(math.inf, 1.0, math.inf, True) == 'exact'
    # Flip log: a compare 0.1 - 0.1 (distance 0 on the console) against 0.1 - 0.09999 on the plain run.
    line = flip_line(7, [(0x82000000, 0.1, 0.1)], [(0x82000000, 0.1, 0.09999)])
    assert 'distance 0' in line and 'OUTSIDE' not in line, line
    line = flip_line(8, [(0x82000000, 1.9999999, None)], [(0x82000000, 2.0000001, None)])
    assert 'from 2 ' in line and 'OUTSIDE' not in line, line
    line = flip_line(7, [(0x82000000, 1.0, 2.0)], [(0x82000000, 1.0, 2.0)])
    assert 'estimate alone' in line
    # Answer texts: 3f800000 (1.0) where the estimate gives 3f800001 (1 + 2^-23); ours 3f800000 is p's.
    assert text_match('a(1 3f800001) | 5', 'a(1 3f800000) | 5', 'a(1 3f800000) | 5') == 'keyed'
    assert text_match('a(1 3f800001) | 5', 'a(1 3f800000) | 5', 'a(1 3f800002) | 5') == 'keyed'   # within 1 + 1 ulp
    assert text_match('a(1 3f800001) | 5', 'a(1 3f800000) | 5', 'a(1 3f800004) | 5') == 'miss'
    assert text_match('a(1 3f800001) | 5', 'a(1 3f800000) | 5', 'a(2 3f800001) | 5') == 'miss'    # a word c and p agree on
    assert text_match('a(1) | 5', 'a(1) b(2) | 5', 'a(1) b(2) | 5') == 'flip'                     # a call the estimate moved
    assert text_match('a(1) | 5', 'a(1) b(2) | 5', 'a(1) b(3) | 5') == 'miss'
    assert text_match('1', '0', '0') == 'flip' and text_match('1', '0', '1') == 'exact' and text_match('1', '1', '0') == 'miss'
    st = {}
    bad, keyed, flips = compare(['1', 'a(3f800001)', '7'], ['0', 'a(3f800000)', '7'], ['0', 'a(3f800000)', '8'], stats=st)
    assert bad == [2] and keyed == 1 and len(flips) == 1, (bad, keyed, flips)
    assert st == {'words': 1, 'eq_p': 1, 'eq_c': 0, 'ulp_p': 0.0}, st
    # A NaN word: the console's 7fc00000 must be ours, even where the plain run gives a number (and the reverse).
    assert text_match('a(7fc00000)', 'a(3f800000)', 'a(3f800000)') == 'miss'
    assert text_match('a(3f800000)', 'a(7fc00000)', 'a(7fc00000)') == 'miss'
    assert text_match('a(7fc00000)', 'a(3f800000)', 'a(7fc00000)') == 'exact'
    assert text_match('a(ffc00000)', 'a(7fc00000)', 'a(7fc00000)') == 'miss'     # the sign too
    print('estkey: self-test passed')


if __name__ == '__main__':
    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    _selftest()
