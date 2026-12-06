#!/usr/bin/env python3
# Self-test of ppcrun.py on hand-written instructions (no game files needed): integer carry, rotate, count,
# signed divide and shift, compares and branches, float rounding and conversion, and the integer record forms
# (CR0 from the 64-bit result, and XER[SO]).
# usage: python3 tools/xbox360-re/checks/ppcrun_selftest.py
import os, random, struct, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from ppcrun import Xex, RETURN

x = Xex(b'')
M64 = (1 << 64) - 1


def run(words, r=None, f=None, so=0):
    x.reset()
    code = x.alloc(4 * len(words) + 4)
    for i, w in enumerate(list(words) + [0x4E800020]):  # ... ; blr
        x.w32(code + 4 * i, w)
    for k, v in (f or {}).items():
        x.setf(k, v)
    regs = {f'r{k}': v & M64 for k, v in (r or {}).items()}
    x.set('r1', 0x700FF000)
    x.set('LR', RETURN)
    x.set('xer_so', so)
    for k, v in regs.items():
        x.set(k, v)
    pc = code
    while pc != RETURN:
        pc = x._step(pc)
    return x


def f32(v): return struct.unpack('>f', struct.pack('>f', v))[0]


def xo_form(xo, rd, ra, rb, rc=0, oe=0):
    """An XO-form integer op (add, subf, mullw, divw ...): OE at bit 10, the 9-bit XO at bits 1..9, Rc at bit 0."""
    return (31 << 26) | (rd << 21) | (ra << 16) | (rb << 11) | (oe << 10) | (xo << 1) | rc


def x_form(xo, rs, ra, rb, rc=0):
    """An X-form logical or shift op (and, or, extsw ...): rS at bits 21, rA at 16, rB at 11, the XO at bits 1..10."""
    return (31 << 26) | (rs << 21) | (ra << 16) | (rb << 11) | (xo << 1) | rc


# (name, record word, plain word or None, register the result is in): the record word's plain twin is run too, and
# the record result must equal its result and the XER[SO] after it.
REC_FORMS = [
    ('add.', xo_form(266, 3, 4, 5, 1), xo_form(266, 3, 4, 5), 3),
    ('addo.', xo_form(266, 3, 4, 5, 1, 1), xo_form(266, 3, 4, 5, 0, 1), 3),
    ('subf.', xo_form(40, 3, 4, 5, 1), xo_form(40, 3, 4, 5), 3),
    ('subfc.', xo_form(8, 3, 4, 5, 1), xo_form(8, 3, 4, 5), 3),
    ('adde.', xo_form(138, 3, 4, 5, 1), xo_form(138, 3, 4, 5), 3),
    ('addze.', xo_form(202, 3, 4, 0, 1), xo_form(202, 3, 4, 0), 3),
    ('neg.', xo_form(104, 3, 4, 0, 1), xo_form(104, 3, 4, 0), 3),
    ('mullw.', xo_form(235, 3, 4, 5, 1), xo_form(235, 3, 4, 5), 3),
    ('mullwo.', xo_form(235, 3, 4, 5, 1, 1), xo_form(235, 3, 4, 5, 0, 1), 3),
    ('mulhwu.', xo_form(11, 3, 4, 5, 1), xo_form(11, 3, 4, 5), 3),
    ('mulld.', xo_form(233, 3, 4, 5, 1), xo_form(233, 3, 4, 5), 3),
    ('divw.', xo_form(491, 3, 4, 5, 1), xo_form(491, 3, 4, 5), 3),
    ('divwo.', xo_form(491, 3, 4, 5, 1, 1), xo_form(491, 3, 4, 5, 0, 1), 3),
    ('divwu.', xo_form(459, 3, 4, 5, 1), xo_form(459, 3, 4, 5), 3),
    ('divd.', xo_form(489, 3, 4, 5, 1), xo_form(489, 3, 4, 5), 3),
    ('and.', x_form(28, 5, 3, 4, 1), x_form(28, 5, 3, 4), 3),
    ('andc.', x_form(60, 5, 3, 4, 1), x_form(60, 5, 3, 4), 3),
    ('or.', x_form(444, 5, 3, 4, 1), x_form(444, 5, 3, 4), 3),
    ('xor.', x_form(316, 5, 3, 4, 1), x_form(316, 5, 3, 4), 3),
    ('nor.', x_form(124, 5, 3, 4, 1), x_form(124, 5, 3, 4), 3),
    ('nand.', x_form(476, 5, 3, 4, 1), x_form(476, 5, 3, 4), 3),
    ('eqv.', x_form(284, 5, 3, 4, 1), x_form(284, 5, 3, 4), 3),
    ('orc.', x_form(412, 5, 3, 4, 1), x_form(412, 5, 3, 4), 3),
    ('slw.', x_form(24, 5, 3, 4, 1), x_form(24, 5, 3, 4), 3),
    ('srw.', x_form(536, 5, 3, 4, 1), x_form(536, 5, 3, 4), 3),
    ('sraw.', x_form(792, 5, 3, 4, 1), x_form(792, 5, 3, 4), 3),
    ('sld.', x_form(27, 5, 3, 4, 1), x_form(27, 5, 3, 4), 3),
    ('srd.', x_form(539, 5, 3, 4, 1), x_form(539, 5, 3, 4), 3),
    ('srad.', x_form(794, 5, 3, 4, 1), x_form(794, 5, 3, 4), 3),
    ('extsb.', x_form(954, 5, 3, 0, 1), x_form(954, 5, 3, 0), 3),
    ('extsh.', x_form(922, 5, 3, 0, 1), x_form(922, 5, 3, 0), 3),
    ('extsw.', x_form(986, 5, 3, 0, 1), x_form(986, 5, 3, 0), 3),
    ('cntlzw.', x_form(26, 5, 3, 0, 1), x_form(26, 5, 3, 0), 3),
    ('cntlzd.', x_form(58, 5, 3, 0, 1), x_form(58, 5, 3, 0), 3),
    ('srawi.', x_form(824, 5, 3, 7, 1), x_form(824, 5, 3, 7), 3),
    ('sradi.', (31 << 26) | (5 << 21) | (3 << 16) | (7 << 11) | (413 << 2) | 1, (31 << 26) | (5 << 21) | (3 << 16) | (7 << 11) | (413 << 2), 3),
    ('rlwinm.', (21 << 26) | (5 << 21) | (3 << 16) | (7 << 11) | (3 << 6) | (28 << 1) | 1, (21 << 26) | (5 << 21) | (3 << 16) | (7 << 11) | (3 << 6) | (28 << 1), 3),
    ('rlwnm.', (23 << 26) | (5 << 21) | (3 << 16) | (4 << 11) | (3 << 6) | (28 << 1) | 1, (23 << 26) | (5 << 21) | (3 << 16) | (4 << 11) | (3 << 6) | (28 << 1), 3),
    ('rldicl.', (30 << 26) | (5 << 21) | (3 << 16) | (7 << 11) | (40 << 5) | 1, (30 << 26) | (5 << 21) | (3 << 16) | (7 << 11) | (40 << 5), 3),
    ('rldicr.', (30 << 26) | (5 << 21) | (3 << 16) | (7 << 11) | (40 << 5) | (1 << 2) | 1, (30 << 26) | (5 << 21) | (3 << 16) | (7 << 11) | (40 << 5) | (1 << 2), 3),
    ('addic.', (13 << 26) | (3 << 21) | (4 << 16) | 0x1234, None, 3),
    ('andi.', (28 << 26) | (5 << 21) | (3 << 16) | 0x0F0F, None, 3),
    ('andis.', (29 << 26) | (5 << 21) | (3 << 16) | 0x8000, None, 3),
]
RANDOM_VALUES = [0, 1, 2, 3, 5, 7, M64, M64 - 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000,
                 (1 << 63) - 1, 1 << 63, M64 >> 1, 0x12345678, 0xF0F0F0F0F0F0F0F0]


CASES = [
    ('addc/adde carry', lambda: (run([0x7C642814, 0x7CC74114], {4: M64, 5: 1, 7: 0, 8: 0}).get('r3'), x.get('r6')), (0, 1)),
    ('rlwinm', lambda: run([0x5483463E], {4: 0x12345678}).reg(3), 0x12),
    ('cntlzw', lambda: run([0x7C830034], {4: 0x00010000}).reg(3), 15),
    ('divw -7/2', lambda: run([0x7C642BD6], {4: -7, 5: 2}).reg(3), -3 & 0xFFFFFFFF),
    ('srawi -3>>1', lambda: run([0x7C830E70], {4: -3}).reg(3), -2 & 0xFFFFFFFF),
    ('fctiwz 2.9', lambda: run([0xFC00081E, 0xD801FFF8, 0x8061FFFC], f={1: 2.9}).reg(3), 2),
    ('fctiwz -2.9', lambda: run([0xFC00081E, 0xD801FFF8, 0x8061FFFC], f={1: -2.9}).reg(3), -2 & 0xFFFFFFFF),
    ('fadds rounds to single', lambda: run([0xEC22182A], f={2: f32(0.1), 3: f32(0.2)}).freg(1), f32(f32(0.1) + f32(0.2))),
    ('cmplw/blt unsigned', lambda: run([0x38600001, 0x7F042840, 0x41980008, 0x38600002], {4: 1, 5: 0xFFFFFFFF}).reg(3), 1),
    ('cmpw/blt signed', lambda: run([0x38600001, 0x7F042800, 0x41980008, 0x38600002], {4: 1, 5: -1}).reg(3), 2),
    ('mulhwu', lambda: run([0x7C642816], {4: 0x80000000, 5: 4}).reg(3), 2),
    ('std/ld', lambda: run([0xF881FFF0, 0xE861FFF0], {4: 0x1122334455667788}).get('r3'), 0x1122334455667788),
    ('extsw', lambda: run([0x7C8307B4], {4: 0xFFFFFFFF}).get('r3'), M64),
    ('fcfid', lambda: run([0xF881FFF0, 0xC801FFF0, 0xFC20069C], {4: -5}).freg(1), -5.0),
    # record forms: the 64-bit result's sign in CR0 (a 32-bit value that is positive as 64 bits is GT)
    ('add. 64-bit GT', lambda: run([xo_form(266, 3, 4, 5, 1)], {4: 0x7FFFFFFF, 5: 1}).get('cr0'), 4),
    ('subf. LT', lambda: run([xo_form(40, 3, 4, 5, 1)], {4: 5, 5: 3}).get('cr0'), 8),
    ('and. EQ', lambda: run([x_form(28, 5, 3, 4, 1)], {5: 0xF0, 4: 0x0F}).get('cr0'), 2),
    ('andis. 64-bit GT', lambda: run([(29 << 26) | (5 << 21) | (3 << 16) | 0x8000], {5: 0x80000000}).get('cr0'), 4),
    ('addic. EQ', lambda: run([(13 << 26) | (3 << 21) | (4 << 16) | 1], {4: M64}).get('cr0'), 2),
    ('sradi. LT 64-bit', lambda: run([(31 << 26) | (5 << 21) | (3 << 16) | (7 << 11) | (413 << 2) | 1], {5: 1 << 63}).get('cr0'), 8),
    ('rlwinm. EQ', lambda: run([(21 << 26) | (5 << 21) | (3 << 16) | (16 << 11) | (0 << 6) | (15 << 1) | 1], {5: 0x10000}).get('cr0'), 2),
    ('SO from XER copied (add.)', lambda: run([xo_form(266, 3, 4, 5, 1)], {4: 1, 5: 1}, so=1).get('cr0'), 5),
    ('divw. OE clear: SO not set by a divide overflow', lambda: (run([xo_form(491, 3, 4, 5, 1)], {4: 0x80000000, 5: M64}).get('cr0') & 1, run([xo_form(491, 3, 4, 5, 1)], {4: 0x80000000, 5: M64}).get('xer_so')), (0, 0)),
    ('mullwo. OE set: overflow sets SO', lambda: (lambda y: (y.get('cr0') & 1, y.get('xer_so')))(run([xo_form(235, 3, 4, 5, 1, 1)], {4: 0x10000, 5: 0x10000})), (1, 1)),
    ('subf. then blt (taken when LT)', lambda: run([xo_form(40, 3, 4, 5, 1), 0x41800008, 0x38600007, 0x38C00005], {4: 5, 5: 3, 3: 9}).reg(3), 0xFFFFFFFE),
    ('subf. then blt (not taken when GT)', lambda: run([xo_form(40, 3, 4, 5, 1), 0x41800008, 0x38600007, 0x38C00005], {4: 3, 5: 5, 3: 9}).reg(3), 7),
]
bad = 0
for name, got, want in CASES:
    g = got()
    bad += g != want
    print('ok ' if g == want else 'BAD', name, g, '' if g == want else f'(want {want})')
# Every record form on random operands (edge values too): its result equals the plain form's, and CR0 is the 64-bit
# result's sign with XER[SO] (the plain form's SO after the instruction, which is the one the CPU leaves).
rng = random.Random(7)
rec_n = rec_bad = 0
for name, rec_word, plain_word, dest in REC_FORMS:
    for trial in range(120):
        a = rng.choice(RANDOM_VALUES) if trial < 80 else rng.getrandbits(64)
        b = rng.choice(RANDOM_VALUES) if trial < 80 else rng.getrandbits(64)
        so_in = trial & 1
        rec = run([rec_word], {3: 0x55, 4: a, 5: b}, so=so_in)   # x is one object: read the record's state first
        res, cr0 = rec.get(f'r{dest}'), rec.get('cr0')
        if plain_word is not None:
            plain = run([plain_word], {3: 0x55, 4: a, 5: b}, so=so_in)
            so_want = plain.get('xer_so') & 1
            ok_res = res == plain.get(f'r{dest}')
        else:
            so_want = so_in
            ok_res = True
        sres = res - (1 << 64) if res >> 63 else res
        want = (8 if sres < 0 else (4 if sres > 0 else 2)) | so_want
        rec_n += 1
        if not ok_res or cr0 != want:
            rec_bad += 1
            if rec_bad <= 10:
                print('BAD record', name, hex(a), hex(b), 'so', so_in, 'res', hex(res), 'cr0', hex(cr0), 'want', hex(want))
print(f'record forms: {rec_n - rec_bad} of {rec_n} cases match')
bad += rec_bad

print('all passed' if not bad else f'{bad} failed')
sys.exit(1 if bad else 0)
