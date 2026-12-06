#!/usr/bin/env python3
# Self-check for ppcguest.py's console estimates (a real Xbox 360's answers, as gta4_data::xenon's tests have them) and
# ppcrun.py's fused multiply-add NaNs (fnmsub keeps a NaN's sign; an invalid one gives the default NaN, sign clear).
# usage: python3 tools/xbox360-re/test_ppcguest.py   (no image needed)
import math, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ppcguest import vrefp, frsqrte
from ppcrun import Xex

for x, want in [(0x00000001, 0x7F800000), (0x3F800000, 0x3F7FF800), (0x41200000, 0x3DCCC800), (0x7F800203, 0x7FC00203),
                (0x87654321, 0xF78EF2DD), (0xFEFEFEFE, 0x80000000), (0xFFFFFFFF, 0xFFFFFFFF)]:
    assert vrefp(x) == want, f'vrefp {x:08X}: {vrefp(x):08X}'
for x, want in [(0x0000000000000000, 0x7FF0000000000000), (0x0000000000000001, 0x617F100000000000),
                (0x000FFFFFFFFFFFFF, 0x5FE0800000000000), (0x3FF0000000000000, 0x3FEF100000000000),
                (0xBFF0000000000000, 0x7FF8000000000000), (0x41DFFFFFFFC00000, 0x3EF7000000000000),
                (0x7FF0000000000000, 0x0000000000000000), (0xFFF4000000000000, 0xFFFC000000000000)]:
    assert frsqrte(x) == want, f'frsqrte {x:016X}: {frsqrte(x):016X}'

x = Xex(b'')
FNMSUB = 63 << 26 | 1 << 21 | 1 << 16 | 3 << 11 | 2 << 6 | 30 << 1    # fnmsub f1, f1, f2, f3: -(f1 * f2 - f3)
x.w32(0x82000000, FNMSUB)
x.w32(0x82000004, 0x4E800020)                                          # blr
neg_nan = struct.unpack('>d', struct.pack('>Q', 0xFFF4000000000123))[0]
for fargs, want in [((math.inf, 0.0, 1.0), 0x7FF8000000000000), ((neg_nan, 2.0, 1.0), 0xFFFC000000000123),
                    ((2.0, 3.0, 1.0), 0xC014000000000000)]:
    x.call(0x82000000, fargs=fargs)
    assert x.get('f1') == want, f'fnmsub {fargs}: {x.get("f1"):016X}'
# fadd f1, f1, f2 with two NaNs and the default NaN on: f1's (the CPU's pick), whatever the host's float unit picks.
import ppcrun
ppcrun.DEFAULT_NAN = True
x.w32(0x82000000, 63 << 26 | 1 << 21 | 1 << 16 | 2 << 11 | 21 << 1)
nan_a, nan_b = (struct.unpack('>d', struct.pack('>Q', w))[0] for w in (0x7FF82468A0000000, 0xFFF8A86420000000))
x.call(0x82000000, fargs=(nan_a, nan_b))
assert x.get('f1') == 0x7FF82468A0000000, f'fadd two NaNs: {x.get("f1"):016X}'
ppcrun.DEFAULT_NAN = False
print('test_ppcguest: ok')
