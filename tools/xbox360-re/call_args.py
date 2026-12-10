#!/usr/bin/env python3
"""call_args.py: the argument registers each answered callee reads, for the renderready specs' calls.

renderready_native.py compares, for a callee a spec lists as `calls={addr: (0, 0)}`, only that a call happened (checker
audit M4: the port could call the right function with the wrong object or flag and still match). This writes
checks/call_args.csv from the exe's code: for every such callee, the integer argument registers (r3..r10) and the float
ones (f1..f13) it reads before writing them on some path from its entry. The harness then logs those registers with
the call on both sides, unless the spec gives `noargs={callee: 'reason'}`. Checker audit 2 M8: every listed callee
is followed, not only those logging none: the harness adds the registers read to those a spec logs.

A register counts as read when an instruction reads it, when a direct call (bl) or a tail call (b out of the function)
goes to a function that reads it (followed the same way), or before an indirect call (bctrl) nothing: those load
their target through r3 first in practice. After a call the volatile registers count as written (except the
__savegpr / __savefpr / __savevmx stubs, which leave them alone). Not listed (the spec keeps logging none of them): a
callee the code can't be followed in (a bctr jump table, an instruction capstone can't decode, no size in
functions.csv), and a callee that reads none.
Ceiling: one straight dataflow, a register written on every path before its first read counts as not taken; a callee
that only reads an argument register to pass it to a jump table or a callee it can't follow is missed.

usage: GTA4_IMAGE=image.bin python3 call_args.py      (rewrites checks/call_args.csv)
"""
import csv, os, struct, sys
from capstone.ppc import PPC_REG_R3, PPC_REG_R10, PPC_REG_F1, PPC_REG_F13, PPC_REG_R0

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from void_results import B, W, access, branch

INTS = set(range(PPC_REG_R3, PPC_REG_R10 + 1))
FLOATS = set(range(PPC_REG_F1, PPC_REG_F13 + 1))
ARGS = INTS | FLOATS
# VMX128 loads and stores (opcode 4, (w & 0x7F3) one of these): rA / rB are integer registers capstone can't decode.
VMX128_MEM = {3, 67, 131, 195, 387, 451, 707, 963, 1027, 1091, 1283, 1347, 1539, 1603, 1795, 1859}
SIZES = {}
_MEMO = {}


def stub(t):
    """A register save stub (its first instruction a store off r1 / r12, or li r11 then a vector store): no clobber."""
    w = W(t)
    if w >> 26 in (62, 54, 36) and (w >> 16) & 31 in (1, 12):
        return True
    return w >> 26 == 14 and (w >> 21) & 31 == 11 and (W(t + 4) >> 26 == 4 or W(t + 4) >> 1 & 0x3FF == 231)


def gpr(n):
    return PPC_REG_R0 + n


def reads(a):
    """The argument registers function a reads before writing them; None when it can't be followed."""
    if a in _MEMO:
        return _MEMO[a]
    n = SIZES.get(a)
    if not n:
        return None
    _MEMO[a] = set()            # a call cycle: what the outer pass finds
    end, IN, work, out = a + n, {a: frozenset()}, [a], set()
    while work:
        pc = work.pop()
        cur = IN[pc]
        k, t = branch(pc)
        succ = [pc + 4]
        if k == 'call':
            if not (type(t) is int and stub(t)):
                if type(t) is int:
                    out |= (reads(t) or set()) - cur
                cur = cur | ARGS
        elif k in ('b', 'bc'):
            if not a <= t < end:
                f = W(t)
                if not (f >> 26 in (58, 50) and (f >> 16) & 31 in (1, 12)):   # not __restgpr / __restfpr: a tail call
                    out |= (reads(t) or set()) - cur
                if k == 'b':
                    continue
            else:
                succ = [t] + ([pc + 4] if k == 'bc' else [])
        elif k == 'ret':
            if not t:
                continue
        elif k == 'bctr':
            _MEMO[a] = None
            return None
        else:
            w = W(pc)
            if w >> 26 == 4 and (w & 0x7F3) in VMX128_MEM:
                rd, wr = {gpr((w >> 16) & 31), gpr((w >> 11) & 31)} - {PPC_REG_R0}, set()
            else:
                acc = access(pc)
                if acc is None:
                    _MEMO[a] = None
                    return None
                rd, wr = acc
            out |= (rd & ARGS) - cur
            cur = cur | (wr & ARGS)
        for s in succ:
            if not a <= s < end:
                continue
            o = IN.get(s)
            nw = cur if o is None else o & cur
            if nw != o:
                IN[s] = nw
                work.append(s)
    _MEMO[a] = out
    return out


def shown(regs):
    """(integer registers as the spec's tuple, float count) for the log."""
    ints = tuple(sorted(r - PPC_REG_R3 + 3 for r in regs & INTS))
    nf = max((r - PPC_REG_F1 + 1 for r in regs & FLOATS), default=0)
    return ints, nf


def main():
    sys.setrecursionlimit(100000)
    sys.path.insert(0, os.path.join(HERE, 'checks'))
    import renderready_native as rn
    SIZES.update({int(r['address'], 16): int(r['size']) for r in csv.DictReader(open(os.path.join(
        HERE, '..', '..', 'rust', 'docs', 'function-index', 'functions.csv'), encoding='utf-8')) if r['size'].isdigit()})
    # Every callee a spec lists (the fake function pointers are no code of theirs).
    callees = sorted(({a for s in rn.SPECS.values() for a in s['calls']} | set(rn.CALL_ARGS)) - set(rn.FAKE_FNS))
    out, unknown = [], 0
    for a in callees:
        r = reads(a)
        if r is None:
            unknown += 1
        elif r:
            ints, nf = shown(r)
            out.append(f"{a:08X},{'.'.join(map(str, ints))},{nf}\n")
    with open(os.path.join(HERE, 'checks', 'call_args.csv'), 'w', newline='\n', encoding='utf-8') as f:
        f.write('address,ints,floats\n')
        f.writelines(out)
    print(f'{len(callees)} callees: {len(out)} read some argument register, {unknown} could not be followed')


if __name__ == '__main__':
    main()
