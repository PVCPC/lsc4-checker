"""The vector multiply-adds' NaN pick (vmxpatch.console_nan) as the AltiVec PEM Rev. 3 gives it: the first NaN of vA,
vB (the added term), vC, quieted (3.2.5.1, 3.2.5.2), and vnmsubfp's not negated (page 6-109), with or without
ppcrun.DEFAULT_NAN.

Made NaNs (MadeNan, ScalarMadeNan): 0x7FC00000 / 0x7FF8000000000000 for every float op, with or without DEFAULT_NAN.

Run: python tools/xbox360-re/test_vmxpatch_nan.py
No game image needed.
"""
import unittest

import ppcrun
import vmxpatch

NA, NB, NC = 0x7F800001, 0xFFA00002, 0x7FC00003   # an SNaN in vA, a negative SNaN in vB, a QNaN in vC
ONE = 0x3F800000


def run(m, ops, regs):
    vmxpatch.VR.clear()
    for r, w in regs.items():
        vmxpatch.setw(r, w)
    vmxpatch.console_nan(vmxpatch.make(m, ops), m, ops)(None)
    return vmxpatch.words(int(ops[0][1:]))


class NanPick(unittest.TestCase):
    def check(self):
        # vmaddfp / vnmsubfp vD,vA,vC,vB: v1 = vA, v2 = vC, v3 = vB.
        for m in ('vmaddfp', 'vnmsubfp'):
            got = run(m, ['v0', 'v1', 'v2', 'v3'], {1: (NA, ONE, ONE, ONE), 2: (NC, NC, ONE, NC), 3: (NB, NB, NB, ONE)})
            self.assertEqual(got, (NA | 0x400000, NB | 0x400000, NB | 0x400000, NC), m)
        # vnmsubfp128 vD,vA,vB is vmaddfp's vD,vA,vB,vD: the accumulator (vD) before vB.
        got = run('vnmsubfp128', ['v0', 'v1', 'v2'], {1: (ONE, NA, ONE, ONE), 2: (NC, ONE, NC, ONE), 0: (NB, ONE, ONE, ONE)})
        self.assertEqual(got[:3], (NB | 0x400000, NA | 0x400000, NC))

    def test_plain(self):
        ppcrun.DEFAULT_NAN = False
        self.check()

    def test_default_nan(self):
        ppcrun.DEFAULT_NAN = True
        try:
            self.check()
        finally:
            ppcrun.DEFAULT_NAN = False


class DotPick(unittest.TestCase):
    """vmsum4fp128 / vmsum3fp128 vD,vA,vB: the first NaN of the products in summing order (vmsum4 lanes 0..3, vmsum3
    (x + z) + y), vA's before vB's in a lane, quieted, and a made NaN 0x7FC00000; with or without DEFAULT_NAN."""
    QA, QB = 0xFFE0EA5A, 0xFFFFFFFF   # 8293A9D8 case 603's two NaN lanes

    def check(self):
        ones, v = (ONE,) * 4, ['v0', 'v1', 'v2']
        self.assertEqual(run('vmsum4fp128', v, {1: (ONE, self.QA, self.QB, ONE), 2: ones}), (self.QA,) * 4)
        self.assertEqual(run('vmsum3fp128', v, {1: (NC, ONE, NC + 1, ONE), 2: ones}), (NC,) * 4)
        # lane z before lane y; in a lane vA's QNaN before vB's SNaN
        self.assertEqual(run('vmsum3fp128', v, {1: (ONE, NA, ONE, ONE), 2: (ONE, ONE, NC, ONE)}), (NC,) * 4)
        self.assertEqual(run('vmsum4fp128', v, {1: (NC, ONE, ONE, ONE), 2: (NA, ONE, ONE, ONE)}), (NC,) * 4)
        # infinity x 0: the default NaN, not the host's
        self.assertEqual(run('vmsum3fp128', v, {1: (0x7F800000, ONE, ONE, ONE), 2: (0, ONE, ONE, ONE)}),
                         (0x7FC00000,) * 4)

    def test_plain(self):
        ppcrun.DEFAULT_NAN = False
        self.check()

    def test_default_nan(self):
        ppcrun.DEFAULT_NAN = True
        try:
            self.check()
        finally:
            ppcrun.DEFAULT_NAN = False



INF, NINF, ZERO = 0x7F800000, 0xFF800000, 0
DN = 0x7FC00000   # the vector unit's default NaN (PEM 3.2.4.2, p. 3-13; 3.2.5.5)


class MadeNan(unittest.TestCase):
    """A NaN the op makes with no NaN operand (infinity x 0, infinity - infinity) is 0x7FC00000 for every vector float
    op, with or without DEFAULT_NAN: not the host's (x86 0xFFC00000) and not vnmsubfp's negated one."""

    def check(self):
        v3, v4 = ['v0', 'v1', 'v2'], ['v0', 'v1', 'v2', 'v3']
        lanes = {1: (INF, INF, ZERO, ONE), 2: (NINF, ZERO, INF, ONE)}
        self.assertEqual(run('vaddfp', v3, lanes)[:3], (DN, INF, INF))
        self.assertEqual(run('vsubfp', v3, {1: (INF, NINF, ONE, ONE), 2: (INF, NINF, ONE, ONE)})[:2], (DN, DN))
        self.assertEqual(run('vmulfp128', v3, lanes)[1:3], (DN, DN))
        for m in ('vmaddfp', 'vnmsubfp'):      # vD,vA,vC,vB: v1 x v2 + v3, and v1 x v2 against an infinite v3
            got = run(m, v4, {1: (INF, ZERO, INF, ONE), 2: (ZERO, INF, ONE, ONE), 3: (ONE, ONE, NINF if m == 'vmaddfp' else INF, ONE)})
            self.assertEqual(got[:3], (DN, DN, DN), m)
        for m in ('vmaddfp128', 'vnmsubfp128'):     # vD = vA x vB +/- vD
            got = run(m, v3, {1: (INF, ZERO, ONE, ONE), 2: (ZERO, INF, ONE, ONE), 0: (ONE, ONE, ONE, ONE)})
            self.assertEqual(got[:2], (DN, DN), m)
        for m in ('vmaddcfp128',):                  # vD = vA x vD + vB
            got = run(m, v3, {1: (INF, ZERO, ONE, ONE), 0: (ZERO, INF, ONE, ONE), 2: (ONE, ONE, ONE, ONE)})
            self.assertEqual(got[:2], (DN, DN), m)

    def test_plain(self):
        ppcrun.DEFAULT_NAN = False
        self.check()

    def test_default_nan(self):
        ppcrun.DEFAULT_NAN = True
        try:
            self.check()
        finally:
            ppcrun.DEFAULT_NAN = False


class ScalarMadeNan(unittest.TestCase):
    """The scalar FPU's made NaN (fadd/fsub/fmul/fdiv and their single forms through ppcrun's p-code ops) is the default
    QNaN, sign clear: 0x7FF8000000000000, single 0x7FC00000; with or without DEFAULT_NAN."""

    def check(self):
        OP, F = ppcrun.OP, ppcrun._falu
        di, dz, dn = 0x7FF0000000000000, 0, 0x7FF8000000000000
        self.assertEqual(F(OP.FLOAT_MULT, di, 8, dz, 8, 8), dn)
        self.assertEqual(F(OP.FLOAT_SUB, di, 8, di, 8, 8), dn)
        self.assertEqual(F(OP.FLOAT_ADD, di, 8, di | 1 << 63, 8, 8), dn)
        self.assertEqual(F(OP.FLOAT_DIV, di, 8, di | 1 << 63, 8, 8), dn)
        self.assertEqual(F(OP.FLOAT_MULT, INF, 4, ZERO, 4, 4), DN)
        self.assertEqual(F(OP.FLOAT_SUB, NINF, 4, NINF, 4, 4), DN)

    def test_plain(self):
        ppcrun.DEFAULT_NAN = False
        self.check()

    def test_default_nan(self):
        ppcrun.DEFAULT_NAN = True
        try:
            self.check()
        finally:
            ppcrun.DEFAULT_NAN = False


class OperandPick(unittest.TestCase):
    """Two-operand ops with NaN operands, the same on every host (DEFAULT_NAN no longer matters): frA's / vA's NaN
    first, else the other's, quieted, sign kept. Before, x86 Python gave fadd / fmul / vaddfp / vmulfp128 the second's
    (a negative one stayed negative), arm64 a signalling one first. frsp quiets a signalling NaN; vlogefp / vexptefp
    quiet vB's."""
    QA, QB, SB = 0x7FF8000000000AAA, 0xFFF8000000000BBB, 0x7FF0000000000CCC   # a QNaN, a negative QNaN, an SNaN
    VA, VB, VS = 0x7FC00AAA, 0xFFC00BBB, 0x7F800CCC

    def test_scalar(self):
        OP, F, q = ppcrun.OP, ppcrun._falu, 1 << 51
        for c in (OP.FLOAT_ADD, OP.FLOAT_SUB, OP.FLOAT_MULT, OP.FLOAT_DIV):
            self.assertEqual(F(c, self.QA, 8, self.QB, 8, 8), self.QA, c)
            self.assertEqual(F(c, self.QA, 8, self.SB, 8, 8), self.QA, c)
            self.assertEqual(F(c, self.SB, 8, self.QA, 8, 8), self.SB | q, c)
            self.assertEqual(F(c, 0x3FF0000000000000, 8, self.SB, 8, 8), self.SB | q, c)
            self.assertEqual(F(c, self.VB, 4, self.VS, 4, 4), self.VB, c)
        self.assertEqual(F(OP.FLOAT_FLOAT2FLOAT, 0x7FF0000020000000, 8, None, None, 4), 0x7FC00001)   # frsp
        self.assertEqual(F(OP.FLOAT_FLOAT2FLOAT, 0xFFF0000020000000, 8, None, None, 4), 0xFFC00001)

    def test_vector(self):
        v3 = ['v0', 'v1', 'v2']
        for m in ('vaddfp', 'vsubfp', 'vmulfp128'):
            got = run(m, v3, {1: (self.VA, self.VA, ONE, self.VS), 2: (self.VB, self.VS, self.VB, self.VA)})
            self.assertEqual(got, (self.VA, self.VA, self.VB, self.VS | 0x400000), m)
        for m in ('vlogefp', 'vlogefp128'):
            self.assertEqual(run(m, ['v0', 'v1'], {1: (self.VS, self.VB, ONE, ONE)})[:2], (self.VS | 0x400000, self.VB), m)

if __name__ == '__main__':
    unittest.main()
