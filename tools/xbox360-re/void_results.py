#!/usr/bin/env python3
"""void_results.py: which renderready specs that name no result (`ret`) are functions that return nothing.

renderready_native.py fails a spec that names no result unless it says ret='void' or its address is in
checks/void_results.csv (checker audit H3: an unnamed result was never compared, so a port returning anything passed).
This writes that csv from the exe's code. A function is listed only on one of two kinds of evidence:
  passthrough   no return path of the function computes r3 or f1 (what reaches each blr / restore-and-return is the
                entry value or a callee's answer), and no caller reads r3 or f1 after the call before writing it.
                Checker audit 2 H5: "no caller" needs callers. A function whose returns hand back a callee's answer and
                that has no direct caller (a virtual method, a callback) is listed only when it sits in a table of
                function pointers and every `lwz rX, slot(rV); mtctr rX; bctrl` site with its slot offset (any table:
                an over-count) leaves r3 and f1 unread; with no such site it is not listed. And a caller "leaves it
                unread" only when the value is written before any read on every path the next 48 instructions take
                (branches followed); reaching a call, a return or a jump out with r3 / f1 untouched counts as a read
                (it is the next callee's argument or this caller's own result). Was: untouched up to the first branch
                counted as not read.
  discarded     every direct caller writes both r3 and f1 before reading them (the value is dropped by all callers)
Not listed (the spec stays failing until it names ret='r3' / 'f1' or a person adds ret='void' with a reason): a return
path computes r3 or f1, a caller reads them, or the code can't be followed (a jump table, a branch out of the function).

usage: GTA4_IMAGE=image.bin python3 -I void_results.py      (rewrites checks/void_results.csv)
"""
import csv, os, re, struct, sys
import capstone
from capstone.ppc import PPC_OP_REG, PPC_OP_MEM, PPC_REG_R3, PPC_REG_F1

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import layout

B = 0x82000000
IMG = open(os.environ['GTA4_IMAGE'], 'rb').read()
MD = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_64)
MD.detail = True
W = lambda pc: struct.unpack_from('>I', IMG, pc - B)[0]
R3, F1 = PPC_REG_R3, PPC_REG_F1


def access(pc):
    """(registers read, registers written) of one instruction; None when capstone can't decode it."""
    i = next(MD.disasm(IMG[pc - B:pc - B + 4], pc), None)
    if i is None:
        return (set(), set()) if W(pc) >> 26 in (4, 5, 6) else None    # VMX128: vector registers only
    m = i.mnemonic.rstrip('.+-')
    regs = [o.reg for o in i.operands if o.type == PPC_OP_REG]
    mem = [o.mem.base for o in i.operands if o.type == PPC_OP_MEM]
    if m.startswith(('st', 'cmp', 'fcmp', 'mt', 'dcb', 'icb', 'tw', 'td')):
        return set(regs + mem), set()
    wr, rd = set(regs[:1]), set(regs[1:]) | set(mem)
    if m.startswith(('rlwimi', 'insrwi', 'inslwi', 'rldimi')):
        rd |= wr
    if re.fullmatch(r'l[a-z]+ux?', m) and not m.startswith('lmw'):
        wr |= set(mem)
    if m == 'lmw' and regs and regs[0] <= R3:
        wr.add(R3)
    return rd, wr


def branch(pc):
    """(kind, target): kind 'call', 'b', 'bc', 'ret' (blr, conditional when bc-like), 'bctr', or None."""
    w = W(pc)
    op, xo, bo = w >> 26, (w >> 1) & 0x3FF, (w >> 21) & 31
    if op == 18:
        off = w & 0x3FFFFFC
        off -= 0x4000000 if off & 0x2000000 else 0
        return ('call' if w & 1 else 'b'), (pc + off) & 0xFFFFFFFF
    if op == 16:
        off = w & 0xFFFC
        off -= 0x10000 if off & 0x8000 else 0
        return ('call' if w & 1 else 'bc' if bo & 0x14 != 0x14 else 'b'), (pc + off) & 0xFFFFFFFF
    if op == 19 and xo in (16, 528):
        return ('call' if w & 1 else 'ret' if xo == 16 else 'bctr'), (bo & 0x14 != 0x14)
    return None, None


def returns(a, n):
    """The kinds of value reaching the function's returns, for r3 and f1: E entry, C a callee's answer, D computed
    here. None when the code can't be followed."""
    end, IN, work, R, F = a + n, {a: ('E', 'E')}, [a], set(), set()
    while work:
        pc = work.pop()
        r3, f1 = IN[pc]
        k, t = branch(pc)
        succ = [pc + 4]
        if k == 'call':
            r3 = f1 = 'C'
        elif k in ('b', 'bc'):
            if not a <= t < end:
                if k == 'bc':
                    return None
                f = W(t)        # out of the function: __restgprlr / __restfpr (ld / lfd off r1 or r12) is a return
                if f >> 26 in (58, 50) and (f >> 16) & 31 in (1, 12):
                    R.update(r3); F.update(f1)
                else:           # a tail call: its answer is the result
                    R.add('C'); F.add('C')
                continue
            succ = [t] + ([pc + 4] if k == 'bc' else [])
        elif k == 'ret':
            R.update(r3); F.update(f1)
            succ = [pc + 4] if t else []
        elif k == 'bctr':
            return None
        else:
            acc = access(pc)
            if acc is None:
                return None
            r3 = 'D' if R3 in acc[1] else r3
            f1 = 'D' if F1 in acc[1] else f1
        for s in succ:
            if not a <= s < end:
                return None
            o = IN.get(s, ('', ''))
            nw = (''.join(sorted(set(o[0] + r3))), ''.join(sorted(set(o[1] + f1))))
            if nw != o:
                IN[s] = nw
                work.append(s)
    return (R, F) if R else None


def after_call(s, budget=48):
    """What the caller at s does with r3 and f1: 'read' or 'dead' (written before any read on every path the next
    `budget` instructions take, branches followed). Reaching a call, a return, a jump table or a jump out of reach with
    the register untouched, or running out of budget, is 'read' (checker audit 2 H5: it is the next callee's argument
    or the caller's own result)."""
    out = {}
    for r in (R3, F1):
        seen, work, v = set(), [s + 4], 'dead'
        while work and v == 'dead':
            pc = work.pop()
            while True:
                if pc in seen:
                    break
                seen.add(pc)
                if len(seen) > budget:
                    v = 'read'
                    break
                k, t = branch(pc)
                if k in ('call', 'ret', 'bctr'):
                    v = 'read'
                    break
                if k in ('b', 'bc'):
                    work.append(t)
                    if k == 'b':
                        break
                    pc += 4
                    continue
                acc = access(pc)
                if acc is None or r in acc[0]:
                    v = 'read'
                    break
                if r in acc[1]:
                    break
                pc += 4
        out[r] = v
    return out


def slot_sites():
    """{slot offset: [bctrl addresses]} for `lwz rX, off(rV)` .. `mtctr rX` .. `bctrl` within 8 instructions."""
    out = {}
    for lo, hi in layout.code(IMG):
        for o in range(lo, hi, 4):
            if W(B + o) != 0x4E800421:      # bctrl
                continue
            ctr = None
            for pc in range(B + o - 4, B + o - 36, -4):
                w = W(pc)
                if ctr is None and w & 0xFC1FFFFF == 0x7C0903A6:        # mtctr rX
                    ctr = (w >> 21) & 31
                elif ctr is not None and w >> 26 == 32 and (w >> 21) & 31 == ctr:   # lwz rX, off(rV)
                    out.setdefault(w & 0xFFFF, []).append(B + o)
                    break
    return out


def slots(targets, code):
    """{function: {slot offsets}}: each aligned word outside the code equal to a target, its offset from the start
    of the run of code addresses it sits in (the table it is in). Checker audit 5 L3: not in .pdata, the exception
    table, where every function with a frame has its start word (each read as a table's slot 0 before)."""
    lo_, hi_ = min(l for l, h in code) + B, max(h for l, h in code) + B
    skip = code + [(va, va + size) for name, va, size, fl in layout.sections(IMG) if name == '.pdata']
    inc = lambda o: any(l <= o < h for l, h in skip)
    out = {}
    for o in range(0, len(IMG) - 3, 4):
        v = W(B + o)
        if v in targets and not inc(o):
            st = o
            while st >= 4 and lo_ <= W(B + st - 4) < hi_:
                st -= 4
            out.setdefault(v, set()).add(o - st)
    return out


def main():
    sys.path.insert(0, os.path.join(HERE, 'checks'))
    import renderready_native as rn
    unnamed = [a for a, s in rn.SPECS.items() if s['ret'] is None]
    sizes = {int(r['address'], 16): int(r['size']) for r in csv.DictReader(open(os.path.join(
        HERE, '..', '..', 'rust', 'docs', 'function-index', 'functions.csv'), encoding='utf-8')) if r['size'].isdigit()}
    sites = {}
    for lo, hi in layout.code(IMG):
        for o in range(lo, hi, 4):
            k, t = branch(B + o)
            if k == 'call' and isinstance(t, int):
                sites.setdefault(t, []).append(B + o)
    out, cand = [], {}
    for key in sorted(unnamed):
        a = key & 0xFFFFFFFF
        use = [after_call(s) for s in sites.get(a, [])]
        if use and all(u[R3] == 'dead' and u[F1] == 'dead' for u in use):
            out.append((key, 'discarded'))
            continue
        if any('read' in u.values() for u in use) or a not in sizes:
            continue
        rf = returns(a, sizes[a])
        if rf and 'D' not in rf[0] | rf[1]:
            if 'C' not in rf[0] | rf[1]:     # (use is empty here: a caller that reads went on above; L3)
                out.append((key, 'passthrough'))
            else:
                cand[key] = a       # hands back a callee's answer and has no direct caller: its table slot's callers decide
    if cand:
        code = layout.code(IMG)
        tab, ss = slots(set(cand.values()), code), slot_sites()
        for key, a in cand.items():
            use = [after_call(s) for off in tab.get(a, ()) for s in ss.get(off, ())]
            if use and all(u[R3] == 'dead' and u[F1] == 'dead' for u in use):
                out.append((key, 'passthrough'))
        out.sort()
    with open(os.path.join(HERE, 'checks', 'void_results.csv'), 'w', newline='\n', encoding='utf-8') as f:
        f.write('address,evidence\n')
        f.writelines(f'{k:08X},{e}\n' for k, e in out)
    print(f'{len(out)} of {len(unnamed)} specs naming no result listed as returning nothing')


if __name__ == '__main__':
    main()
