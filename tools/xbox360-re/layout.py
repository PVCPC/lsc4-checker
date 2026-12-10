# The unpacked image's layout, read from its own PE header, so the tools work on the disc image and the TU8 one
# (board row F5f: the two builds put .text and .pdata in different places). Offsets are file offsets in the
# image (address - 0x82000000).
import struct

B = 0x82000000


def sections(d):
    """(name, file offset, size, characteristics) of every section."""
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    count, = struct.unpack_from('<H', d, pe + 6)
    opt, = struct.unpack_from('<H', d, pe + 20)
    out = []
    for i in range(count):
        s = pe + 24 + opt + i * 40
        size, va = struct.unpack_from('<II', d, s + 8)
        out.append((d[s:s + 8].rstrip(b'\0').decode('latin1'), va, size, struct.unpack_from('<I', d, s + 36)[0]))
    return out


def code(d):
    """(start, end) file offsets of the code sections, end rounded down to a whole instruction."""
    return [(va, va + (size & ~3)) for name, va, size, fl in sections(d) if fl & 0x20]


def pdata(d):
    """{function address: length in bytes} from .pdata: every function with a stack frame."""
    va, size = next((va, size) for name, va, size, fl in sections(d) if name == '.pdata')
    out = {}
    for o in range(va, va + size, 8):
        a, x = struct.unpack_from('>II', d, o)
        if a:
            out[a] = ((x >> 8) & 0x3fffff) * 4
    return out
