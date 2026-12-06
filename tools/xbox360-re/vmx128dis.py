# Decodes the Xbox 360's VMX128 instructions (the 128-register vector forms capstone doesn't know) to text.
# Written from the instruction formats as Xenia documents them (ppc_decode_data.h, ppc_opcode_lookup_gen.cc,
# BSD licence): the same bit fields and the same opcode selectors, in Python.
#   decode(word) -> "vmaddfp128 v13, v0, v32" or None
# usage (stand-alone): python3 -I vmx128dis.py 100058c3 ...


def bits(w, a, b):
    """Bits a..b of w, big-endian numbering (bit 0 is the top bit), as Xenia's ExtractBits."""
    return (w >> (31 - b)) & ((1 << (b - a + 1)) - 1)


def lo(w, at, n):
    """n bits from bit `at` counting up from the bottom bit."""
    return (w >> at) & ((1 << n) - 1)


def vd(w):
    return lo(w, 21, 5) | (lo(w, 2, 2) << 5)


def va(w):
    return lo(w, 16, 5) | (lo(w, 5, 1) << 5) | (lo(w, 10, 1) << 6)


def vb(w):
    return lo(w, 11, 5) | (lo(w, 0, 2) << 5)


MEMORY = {
    0b00000000011: 'lvsl128', 0b00001000011: 'lvsr128', 0b00010000011: 'lvewx128', 0b00011000011: 'lvx128',
    0b00110000011: 'stvewx128', 0b00111000011: 'stvx128', 0b01011000011: 'lvxl128', 0b01111000011: 'stvxl128',
    0b10000000011: 'lvlx128', 0b10001000011: 'lvrx128', 0b10100000011: 'stvlx128', 0b10101000011: 'stvrx128',
    0b11000000011: 'lvlxl128', 0b11001000011: 'lvrxl128', 0b11100000011: 'stvlxl128', 0b11101000011: 'stvrxl128',
}
OP5 = {
    0b000001: 'vaddfp128', 0b000101: 'vsubfp128', 0b001001: 'vmulfp128', 0b001101: 'vmaddfp128', 0b010001: 'vmaddcfp128',
    0b010101: 'vnmsubfp128', 0b011001: 'vmsum3fp128', 0b011101: 'vmsum4fp128', 0b100000: 'vpkshss128', 0b100001: 'vand128',
    0b100100: 'vpkshus128', 0b100101: 'vandc128', 0b101000: 'vpkswss128', 0b101001: 'vnor128', 0b101100: 'vpkswus128',
    0b101101: 'vor128', 0b110000: 'vpkuhum128', 0b110001: 'vxor128', 0b110100: 'vpkuhus128', 0b110101: 'vsel128',
    0b111000: 'vpkuwum128', 0b111001: 'vslo128', 0b111100: 'vpkuwus128', 0b111101: 'vsro128',
}
OP6_3 = {  # one source register and a 5-bit immediate
    0b0100011: 'vcfpsxws128', 0b0100111: 'vcfpuxws128', 0b0101011: 'vcsxwfp128', 0b0101111: 'vcuxwfp128',
    0b0110011: 'vrfim128', 0b0110111: 'vrfin128', 0b0111011: 'vrfip128', 0b0111111: 'vrfiz128', 0b1100011: 'vrefp128',
    0b1100111: 'vrsqrtefp128', 0b1101011: 'vexptefp128', 0b1101111: 'vlogefp128', 0b1110011: 'vspltw128',
    0b1110111: 'vspltisw128', 0b1111111: 'vupkd3d128',
}
OP6_CMP = {0b000000: 'vcmpeqfp128', 0b001000: 'vcmpgefp128', 0b010000: 'vcmpgtfp128', 0b011000: 'vcmpbfp128', 0b100000: 'vcmpequw128'}
OP6 = {
    0b000101: 'vrlw128', 0b001101: 'vslw128', 0b010101: 'vsraw128', 0b011101: 'vsrw128', 0b101000: 'vmaxfp128',
    0b101100: 'vminfp128', 0b110000: 'vmrghw128', 0b110100: 'vmrglw128', 0b111000: 'vupkhsb128', 0b111100: 'vupklsb128',
}
# Which of these take the destination as an input too: vmaddfp128 is vD = vA * vB + vD (Xenia's emitter, and the
# running mean 0x8225A6E0 makes with it); vmaddcfp128 is vD = vA * vD + vB (below); vnmsubfp128 vD = -(vA * vB - vD).
ACCUMULATE = {'vmaddfp128', 'vnmsubfp128'}
ONE_SOURCE = {'vpkshss128', 'vpkshus128', 'vpkswss128', 'vpkswus128', 'vpkuhum128', 'vpkuhus128', 'vpkuwum128', 'vpkuwus128',
              'vupkhsb128', 'vupklsb128'}


# The Xbox 360's own forms in opcode 31 (load/store vector left/right indexed, 32 registers).
OP31 = {519: 'lvlx', 551: 'lvrx', 647: 'stvlx', 679: 'stvrx', 775: 'lvlxl', 807: 'lvrxl', 903: 'stvlxl', 935: 'stvrxl'}


def decode(w):
    op = w >> 26
    if op == 31:
        name = OP31.get((w >> 1) & 0x3FF)
        return name and '%s v%d, r%d, r%d' % (name, lo(w, 21, 5), lo(w, 16, 5), lo(w, 11, 5))
    if op == 4:
        k = (bits(w, 21, 27) << 4) | bits(w, 30, 31)
        if k in MEMORY:
            return '%s v%d, r%d, r%d' % (MEMORY[k], vd(w), lo(w, 16, 5), lo(w, 11, 5))
        if bits(w, 27, 27) == 1:
            return 'vsldoi128 v%d, v%d, v%d, %d' % (vd(w), va(w), vb(w), lo(w, 6, 4))
        return None
    if op == 5:
        if ((bits(w, 22, 22) << 5) | bits(w, 27, 27)) == 0:
            return 'vperm128 v%d, v%d, v%d, v%d' % (vd(w), va(w), vb(w), lo(w, 6, 3))
        k = (bits(w, 22, 25) << 2) | bits(w, 27, 27)
        name = OP5.get(k)
        if not name:
            return None
        if name == 'vmaddfp128':
            return '%s v%d, v%d, v%d    ; v%d = v%d * v%d + v%d' % (name, vd(w), va(w), vb(w), vd(w), va(w), vb(w), vd(w))
        if name == 'vnmsubfp128':
            return '%s v%d, v%d, v%d    ; v%d = v%d - v%d * v%d' % (name, vd(w), va(w), vb(w), vd(w), vd(w), va(w), vb(w))
        if name == 'vmaddcfp128':
            return '%s v%d, v%d, v%d    ; v%d = v%d * v%d + v%d' % (name, vd(w), va(w), vb(w), vd(w), va(w), vd(w), vb(w))
        if name in ONE_SOURCE:
            return '%s v%d, v%d, v%d' % (name, vd(w), va(w), vb(w))
        return '%s v%d, v%d, v%d' % (name, vd(w), va(w), vb(w))
    if op == 6:
        if ((bits(w, 21, 22) << 5) | bits(w, 26, 27)) == 0b0100001:
            perm = lo(w, 16, 5) | (lo(w, 6, 3) << 5)
            return 'vpermwi128 v%d, v%d, 0x%02x' % (vd(w), vb(w), perm)
        k = (bits(w, 21, 23) << 4) | bits(w, 26, 27)
        if k in (0b1100001, 0b1110001):
            name = 'vpkd3d128' if k == 0b1100001 else 'vrlimi128'
            return '%s v%d, v%d, %d, %d' % (name, vd(w), vb(w), lo(w, 16, 5), lo(w, 6, 2))
        k = bits(w, 21, 27)
        if k in OP6_3:
            return '%s v%d, v%d, %d' % (OP6_3[k], vd(w), vb(w), lo(w, 16, 5))
        k = (bits(w, 22, 24) << 3) | bits(w, 27, 27)
        if k in OP6_CMP:
            return '%s%s v%d, v%d, v%d' % (OP6_CMP[k], '.' if lo(w, 6, 1) else '', vd(w), va(w), vb(w))
        k = (bits(w, 22, 25) << 2) | bits(w, 27, 27)
        if k in OP6:
            return '%s v%d, v%d, v%d' % (OP6[k], vd(w), va(w), vb(w))
    return None


if __name__ == '__main__':
    import sys
    for a in sys.argv[1:]:
        print(a, decode(int(a, 16)))
