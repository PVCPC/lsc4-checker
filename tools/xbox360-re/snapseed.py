#!/usr/bin/env python3
# Real objects from a memory snapshot (the nm-workbench oracle's .bin: the 360 exe recompiled, so its guest layouts are
# the console's) as an RR draw (renderready_native's `snap` knob). A snapshot is 'SNAP', the context size, the context,
# a links block (u32 tag, u32 n, n * 1028 bytes), then (u64 guest address, u64 length, bytes) for every committed
# region.
#
# objects(path, vt, roots): the objects whose word +0 is the vtable `vt` (one view of each: the snapshot holds the heap
# at 0xA0.., 0xC0.. and 0xE0..; the one the roots' words point into), with the words at the `roots` globals. Cached per
# snapshot in $RR_SNAP_CACHE (default ~/.cache/lsc4-snap). page(path, n): guest page n's bytes from the snapshot, for
# a heap page (None otherwise): the case's memory is taken from the snapshot page by page as the exe first touches it.
#
# usage: py snapseed.py <snapshot> <vtable hex> [global hex ...]
import bisect, functools, hashlib, os, pickle, struct, sys

import numpy as np

PAGE = 0x1000
# The heap the oracle's snapshots hold the game's objects in. 0x40000000.. (the RR guest's own blocks) and the
# image (the RR's own TU8 image) are left out.
HEAP = (0xA0000000, 0x100000000)


class Snap:
    def __init__(self, path):
        self.m = np.memmap(path, dtype=np.uint8, mode='r')
        cs = struct.unpack('<I', bytes(self.m[4:8]))[0]
        p = 8 + cs
        n = struct.unpack('<I', bytes(self.m[p + 4:p + 8]))[0]
        p += 8 + n * 1028
        self.regs = []  # (guest, file offset, length)
        while p + 16 <= len(self.m):
            off, n = struct.unpack('<QQ', bytes(self.m[p:p + 16]))
            p += 16
            self.regs.append((off, p, n))
            p += n
        self.regs.sort()
        self.keys = [r[0] for r in self.regs]

    def at(self, a, n):
        i = bisect.bisect_right(self.keys, a) - 1
        if i < 0:
            return None
        g, f, ln = self.regs[i]
        if not (g <= a and a + n <= g + ln):
            return None
        return bytes(self.m[f + a - g:f + a - g + n])

    def find(self, word):
        pat, out = struct.pack('>I', word), []
        for g, f, n in self.regs:
            if not HEAP[0] <= g < HEAP[1]:
                continue
            b = bytes(self.m[f:f + n])
            i = b.find(pat)
            while i >= 0:
                if i % 4 == 0:
                    out.append(g + i)
                i = b.find(pat, i + 1)
        return out


@functools.lru_cache(maxsize=None)
def snap(path):
    return Snap(path)


def page(path, n):
    a = n * PAGE
    return snap(path).at(a, PAGE) if HEAP[0] <= a < HEAP[1] else None


def objects(path, vt, roots=()):
    if os.path.getsize(path) < 1 << 24:
        return []  # a links-only dump (the oracle's *_post.bin), no heap
    key = hashlib.sha1(f'{os.path.abspath(path)} {os.path.getsize(path)} {vt:x} {roots}'.encode()).hexdigest()[:16]
    cache = os.environ.get('RR_SNAP_CACHE') or os.path.join(os.path.expanduser('~'), '.cache', 'lsc4-snap')
    cf = os.path.join(cache, key + '.pkl')
    if os.path.exists(cf):
        with open(cf, 'rb') as f:
            return pickle.load(f)
    s = snap(path)
    gl = [(r, s.at(r, 4)) for r in roots if s.at(r, 4) is not None]
    out = s.find(vt)
    views = {struct.unpack('>I', w)[0] >> 29 for _, w in gl}
    out = [o for o in out if o >> 29 in views] or out[:1]
    res = [(o, gl) for o in out]
    os.makedirs(cache, exist_ok=True)
    with open(cf, 'wb') as f:
        pickle.dump(res, f)
    return res


if __name__ == '__main__':
    for o, gl in objects(sys.argv[1], int(sys.argv[2], 16), tuple(int(a, 16) for a in sys.argv[3:])):
        print(f'{o:#x}: globals {[(hex(a), w.hex()) for a, w in gl]}')
