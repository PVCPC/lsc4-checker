#!/usr/bin/env python3
# Which checked functions the checks only half test (board row Z4a): a function is `weak` when one of its conditional
# branches that the checks ran only ever went one way, or code it can reach never ran, so part of it was never compared
# with ours; `flat` when no conditional branch ran at all (nothing to tell); `strong` when at least one ran, every
# conditional branch they ran went both ways and everything reachable ran. Read from what ppcrun.py kept with PPCRUN_COVERAGE=<folder> set while the
# checks ran (one line per instruction and way: address, 1 when it went on to the next instruction). Only branches
# that ran count, so data between functions is never taken for code. A function no ppcrun run reached (a check against
# a recording of the game) gets no verdict.
#   PPCRUN_COVERAGE=/tmp/cov python3 checks/<check>.py ...     (every check, then)
#   GTA4_IMAGE=<image> python3 coverage.py /tmp/cov            writes rust/docs/function-index/coverage.csv
#   python3 coverage.py merge <gate outputs...>                 a gate's recount lines into it (merge, audit 5 M3)
# Checker audit 2 M15: a file named <row>_<pid>.txt (renderready_native.py's RR runs) credits only the functions its
# <row>.credit lists (the function the row's spec runs, and its `inline` callees); a file with no row in its name (a
# named check, an old folder) credits every function it ran, as before.
# A branch that can only ever go one way (the compiled code repeats a test already made, so no input reaches the other
# way) is listed with its reason in one_way_branches.csv; it counts as tested both ways only when (checker audit H4):
#  - its kind is `game` (the game itself can't take the other way). `harness` (only the checker can't drive it: a stub,
#    a scripted answer, ppcguest's time base) or no kind never counts: the game does go both ways there;
#  - oneway_check.py proves it from the exe's code (checker audit 2, finding 17: a reason is a sentence nobody
#    checked): the branch repeats a test already made on unchanged registers, or its other way faults on the null
#    page first. Any other `game` line reads `game, unconfirmed` and never counts; a proved line must go the proved way;
#  - it ran and went one way, the way its reason says when the reason starts with one ("never taken", "always taken",
#    "never falls through", ...). A listed branch that went both ways or the other way is printed as stale.
# Checker audit 5 M3: each line carries the hashes it was measured under: `checker` and `spec` (the checker and the
# row's spec, as a proof line has them; spec empty for a function with no spec) and `rules` (rule_hashes: this file,
# oneway_check.py, the row's one_way_branches.csv lines and its size). Once the file has the columns and proved.csv
# exists, map_audit.py and function_index.py count a line only under all three as they are now (proved.HASHED holds
# the file then, so the columns cannot be taken out again). Before, a line outlived the rules that wrote it: 52 of
# #5132's 358 gated rows read COV-MISMATCH, every one a line written before H4, finding 17 or M15 tightened them.
import collections, csv, hashlib, os, re, struct, sys, tokenize

import oneway_check

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(HERE, '..', '..', 'rust', 'docs', 'function-index')
BASE = 0x82000000
HEADER = 'address,ran,instructions,branches,both_ways,verdict,checker,spec,rules\n'
LINE = re.compile(r'[0-9A-F]{8},\d+,\d+,\d+,\d+,(strong|weak|flat),[0-9a-f]{12},([0-9a-f]{12})?,[0-9a-f]{12}')


def unreached(a, n, ways, word):
    """Checker audit H5: the instructions of the function at a (n bytes) that its entry can reach but that never ran,
    taking each conditional branch that ran only the ways it went (so code behind a one-way branch, and padding or
    data after the last return, is left out). A jump table (bctr) reaches every instruction: its arms are not
    followed one by one. word(pc) is the instruction at pc."""
    seen, todo = set(), [a]
    while todo:
        pc = todo.pop()
        if pc in seen or not a <= pc < a + n:
            continue
        seen.add(pc)
        w = word(pc)
        op, xo, always, lk = w >> 26, (w >> 1) & 0x3FF, (w >> 21) & 0x14 == 0x14, w & 1
        went = ways.get(pc, {True, False})              # (one that never ran: both ways open)
        if op == 18 and not lk:                         # b: a target out of the function is a tail call or a return
            todo.append((pc + (w & 0x3FFFFFC) - (0x4000000 if w & 0x2000000 else 0)) & 0xFFFFFFFF)
        elif op == 16 and not lk:                       # bc
            if True in went and not always:
                todo.append(pc + 4)
            if False in went or always:
                todo.append((pc + (w & 0xFFFC) - (0x10000 if w & 0x8000 else 0)) & 0xFFFFFFFF)
        elif op == 19 and xo == 528 and not lk:         # bctr
            return [x for x in range(a, a + n, 4) if x not in ways]
        elif op == 19 and xo == 16 and not lk:          # blr: a conditional one goes on when it went on
            if True in went and not always:
                todo.append(pc + 4)
        else:
            todo.append(pc + 4)
    return sorted(x for x in seen if x not in ways)


def conditional(w):
    """True for bc / bclr / bcctr whose BO does not say branch always."""
    op, bo = w >> 26, (w >> 21) & 31
    return (op == 16 or (op == 19 and (w >> 1) & 0x3FF in (16, 528))) and bo & 0x14 != 0x14


WAY = re.compile(r'(?:\w+ )?(never taken|always falls through|never falls through|always taken)\b', re.I)


def one_way_rows(image):
    """branch -> (kind, the way it goes: True on to the next instruction, False taken, None the reason doesn't say).
    A `game` line the exe's code doesn't prove (oneway_check.py), or proves the other way from its reason, gets kind
    `game, unconfirmed`; a proved one takes the proved way."""
    ok, out = oneway_check.confirmed(image), {}
    for r in csv.DictReader(open(os.path.join(INDEX, 'one_way_branches.csv'), encoding='utf-8')):
        m = WAY.match(r['reason'].strip())
        b, kind, way = int(r['branch'], 16), (r.get('kind') or '').strip(), m and m.group(1).lower() in ('never taken', 'always falls through')
        if kind == 'game':
            if b not in ok or m and way != ok[b]:
                kind = 'game, unconfirmed'
            else:
                way = ok[b]
        out[b] = (kind, way)
    return out


def counted(pc, went, one_way, stale=None):
    """Did the conditional branch at pc, which went the ways in `went`, go both ways or count as one way?"""
    if len(went) == 2:
        if pc in one_way and stale is not None:
            stale.append('%08X went both ways' % pc)
        return True
    if pc not in one_way:
        return False
    kind, way = one_way[pc]
    if way is not None and went != {way}:
        if stale is not None:
            stale.append('%08X went the other way from its reason' % pc)
        return False
    return kind == 'game'


def rule_hashes(index=INDEX):
    """{row: 12 hex digits}: the rules that judge its coverage.csv line (see the header)."""
    h = hashlib.sha256()
    for m in ('coverage.py', 'oneway_check.py'):
        toks = tokenize.generate_tokens(open(os.path.join(HERE, m), encoding='utf-8').readline)
        h.update(m.encode() + ' '.join(t.string for t in toks if t.type not in (tokenize.COMMENT, tokenize.NL)).encode())
    ow, p = collections.defaultdict(list), os.path.join(index, 'one_way_branches.csv')
    for r in (csv.DictReader(open(p, encoding='utf-8')) if os.path.exists(p) else ()):
        ow[r['function'].upper()].append('|'.join((r['branch'].upper(), r['reason'].strip(), (r.get('kind') or '').strip())))
    return {r['address'].upper(): hashlib.sha256(h.digest() + r['size'].encode() + '\n'.join(sorted(ow[r['address'].upper()])).encode()).hexdigest()[:12]
            for r in csv.DictReader(open(os.path.join(index, 'functions.csv'), encoding='utf-8'))}


def ways_of(folder, size):
    """address -> {True, False}: went on to the next instruction or not, in the runs the folder kept (size: {function:
    bytes}). Checker audit 2 M15: a row's own run credits only what its .credit lists. covrow.py reads it here too: its
    own reader took every run for every function, so its line could claim more than this recount (audit 5 M3)."""
    ways = {}
    for name in os.listdir(folder):
        if not name.endswith('.txt'):
            continue
        m = re.match(r'([0-9A-F]{8})_\d+\.txt$', name)
        cr = None
        if m:   # a row's own run: only what its .credit lists
            try:
                cr = [(a, a + size.get(a, 0)) for a in (int(x, 16) for x in open(os.path.join(folder, m.group(1) + '.credit')).read().split())]
            except OSError:
                cr = [(int(m.group(1), 16), int(m.group(1), 16) + size.get(int(m.group(1), 16), 0))]
        for line in open(os.path.join(folder, name)):
            pc, on = line.split()
            pc = int(pc, 16)
            if cr is None or any(lo <= pc < hi for lo, hi in cr):
                ways.setdefault(pc, set()).add(on == '1')
    return ways


def line(a, n, ways, word, one_way, stale=None):
    """The coverage.csv line of the function at a (n bytes) up to its verdict, or None when none of it ran. Checker
    audit H5: strong needs something measured and nothing reachable left out: `weak` when code the function can reach
    never ran, `flat` when no conditional branch ran (nothing went two ways to see). word(pc): the instruction at pc."""
    ran = [pc for pc in range(a, a + n, 4) if pc in ways]
    if not ran:
        return None
    br = [pc for pc in ran if conditional(word(pc))]
    both = sum(counted(pc, ways[pc], one_way, stale) for pc in br)
    return ('%08X' % a, len(ran), n // 4, len(br), both,
            'weak' if both < len(br) or unreached(a, n // 4 * 4, ways, word) else 'flat' if not br else 'strong')


def stamp(lines):
    """The lines with the hashes they are measured under: checker, spec, rules (audit 5 M3, see the header)."""
    import proved
    ck, specs, rules = proved.checker_hash(), proved.spec_hashes(), rule_hashes()
    return [o + (ck, specs.get(o[0], ''), rules[o[0]]) for o in lines]


def merge(files, path=os.path.join(INDEX, 'coverage.csv')):
    """Each line with its hashes (a gate's `COV <line>`, or a csv line) replaces its row's line in coverage.csv, the
    last one given winning; the file takes the hash columns, and a line it had without them keeps them empty (it no
    longer counts: proved.HASHED must list the file in the same PR, map_audit.py says so)."""
    have = {l[:8].upper(): l for l in open(path, encoding='utf-8').read().replace('\r', '').splitlines()[1:]}
    for f in files:
        for l in open(f, encoding='utf-8', errors='replace').read().replace('\r', '').splitlines():
            l = l[4:] if l.startswith('COV ') else l
            if LINE.fullmatch(l):
                have[l[:8]] = l
    with open(path, 'w', encoding='utf-8', newline='\n') as out:
        out.write(HEADER)
        out.writelines(l + ',,,' * (l.count(',') == 5) + '\n' for _, l in sorted(have.items()))


def main():
    if sys.argv[1] == 'merge':
        return merge(sys.argv[2:])
    folder = sys.argv[1]
    image = open(os.environ['GTA4_IMAGE'], 'rb').read()
    fns = [(int(r['address'], 16), int(r['size'] or 0))
           for r in csv.DictReader(open(os.path.join(INDEX, 'functions.csv'), encoding='utf-8'))]
    ways, word = ways_of(folder, dict(fns)), lambda pc: struct.unpack_from('>I', image, pc - BASE)[0]
    one_way, stale = one_way_rows(image), []
    out = stamp([o for o in (line(a, n, ways, word, one_way, stale) for a, n in fns) if o])
    with open(os.path.join(INDEX, 'coverage.csv'), 'w', encoding='utf-8', newline='\n') as f:
        f.write(HEADER)
        f.writelines(','.join(map(str, o)) + '\n' for o in out)
    weak = sum(o[5] != 'strong' for o in out)                # (weak or flat)
    print(f'{len(out):,} functions ran: {len(out) - weak:,} strong, {weak:,} weak')
    for x in stale:
        print('one_way_branches.csv stale:', x)


if __name__ == '__main__':
    _w = {0x100: 0x41820008, 0x104: 0x38600000, 0x108: 0x4E800020, 0x10C: 0, 0x200: 0x4E800420, 0x204: 0x60000000}.get
    assert unreached(0x100, 16, {0x100: {True}, 0x104: {True}, 0x108: {True}}, _w) == []      # padding left out
    assert unreached(0x100, 16, {0x100: {False}, 0x108: {True}}, _w) == []                    # behind a one-way branch
    assert unreached(0x100, 16, {0x100: {True, False}, 0x108: {True}}, _w) == [0x104]
    assert unreached(0x200, 8, {0x200: {False}}, _w) == [0x204]                                # a jump table's arms
    assert conditional(0x4182000C) and not conditional(0x4280000C) and conditional(0x4D9E0020) and not conditional(0x4E800020)
    _ow = {1: ('game', True), 2: ('harness', None), 3: ('', None), 4: ('game', None)}
    assert counted(9, {True, False}, _ow) and counted(1, {True}, _ow) and not counted(1, {False}, _ow)
    assert not counted(2, {True}, _ow) and not counted(3, {False}, _ow) and counted(4, {False}, _ow) and not counted(9, {True}, _ow)
    import tempfile                     # audit 5 M3: a row's rules move with its one-way lines and its size, no other's
    with tempfile.TemporaryDirectory() as _t:
        _f = lambda name, text: open(os.path.join(_t, name), 'w', encoding='utf-8').write(text)
        _f('functions.csv', 'address,size\n82000000,8\n82000010,8\n')
        _f('one_way_branches.csv', 'function,branch,reason,kind\n82000000,82000004,never taken: x,game\n')
        _r0 = rule_hashes(_t)
        _f('one_way_branches.csv', 'function,branch,reason,kind\n82000000,82000004,never taken: x,harness\n')
        _r1 = rule_hashes(_t)
        _f('functions.csv', 'address,size\n82000000,8\n82000010,12\n')
        _r2 = rule_hashes(_t)
        assert _r0['82000000'] != _r1['82000000'] and _r0['82000010'] == _r1['82000010']
        assert _r1['82000000'] == _r2['82000000'] and _r1['82000010'] != _r2['82000010']
        _f('coverage.csv', 'address,ran,instructions,branches,both_ways,verdict\n82000010,2,2,0,0,flat\n82000000,1,2,1,0,weak\n')
        _f('gate.out', 'COV 82000000,2,2,1,1,strong,c00000000001,,a00000000001\nCOV \nCOV 82000020,1,2,0,0,weak\n')
        merge([os.path.join(_t, 'gate.out')], os.path.join(_t, 'coverage.csv'))
        assert open(os.path.join(_t, 'coverage.csv')).read() == HEADER + '82000000,2,2,1,1,strong,c00000000001,,a00000000001\n82000010,2,2,0,0,flat,,,\n'
    main()
