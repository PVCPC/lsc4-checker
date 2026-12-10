"""Physics level, simulator and fragment bootstrap fixtures for 0x82478AF8."""
from struct import pack

_ALLOCATE = 0x821B3510
_CALLBACK = 0x8284D220
_EMPTY_CALLBACK = 0x82478A80
_MANAGER = 0x827ADB48
_LOAD_MATERIALS, _FIND_MATERIAL, _PLACE_ENTITY = 0x82657F98, 0x82140000, 0x82140060

CALLS = {
    0x826225E0: (0, 0), 0x82622648: (0, 0), 0x826226B0: (0, 0),
    _ALLOCATE: (1, 0), 0x8294BD68: (1, 0), 0x8294BE28: (3, 0), 0x8294BE20: (2, 0),
    0x8294BEA0: (2, 0), 0x8294E208: (1, 0), 0x82956718: (1, 0), 0x82953088: (1, 0),
    0x82954618: (2, 0), 0x82955838: (5, 0), _CALLBACK: (5, 0), 0x829530B0: ((3, 4, 5, 12, 13), 0),
    0x82953A68: (1, 0), 0x8284E1C0: (1, 0), 0x8297B6B8: (3, 0), 0x826BDC18: (0, 0),
    _LOAD_MATERIALS: (2, 0), 0x8296A278: (1, 0), 0x82953AB0: (1, 0), 0x82953AD0: (0, 1),
    0x8228A1E0: (0, 0), 0x825FD6B8: (0, 0), 0x82955BE0: (0, 0), 0x8284F310: (2, 0),
    0x82477670: (0, 0), 0x827C2420: (1, 0), 0x8284E830: (1, 0), _EMPTY_CALLBACK: (1, 0),
    _MANAGER: (tuple(range(3, 19)), 0), 0x8261FBA0: (1, 0), 0x827ACC98: (2, 0),
    0x821B3560: (1, 0), 0x827ACCA0: (3, 0), 0x821B5038: (1, 0), 0x8287AC38: (0, 0),
    0x8287A6A8: (3, 0), 0x8261C7C8: (0, 0), 0x8287A408: (1, 1), 0x8287A4E0: (1, 1),
    0x8287A4E8: (1, 1), _FIND_MATERIAL: (2, 0), 0x8299B4A8: (1, 1), 0x823B33F8: (1, 0),
    _PLACE_ENTITY: (4, 0), 0x822BCA90: (0, 0),
}
ANSWER_SELF = {addr: 3 for addr in (0x8294BD68, 0x82956718, _EMPTY_CALLBACK, _MANAGER, 0x823B33F8)}
SHOW_MEM = {0x8294BE28: [(4, 12), (5, 12)], 0x82953A68: [(3, 12)],
            0x8284F310: [(4, 0)], _CALLBACK: [(6, 4)], _PLACE_ENTITY: [(4, 64)]}
# Six by-value callback blocks, the split delegate's second doubleword and the three settings between them.
SHOW_SP = {_MANAGER: [(offset - 0x400, size) for offset, size in [
    (0x58, 8), (0x60, 16), (0x70, 16), (0x80, 16), (0x94, 4), (0xA0, 16), (0xB4, 4),
    (0xBE, 2), (0xC0, 16), (0xD0, 16), (0xE7, 1),
]]}


def _word(c, addr, value):
    c.put(addr, pack('>I', value & 0xFFFFFFFF))


def _text(c, value):
    address = c.g.alloc(len(value) + 1)
    c.put(address, value + b'\0')
    return address


def physics_startup_case(rng, c, _args):
    # Include the shipped capacities (90 peds and 100 vehicles). Smaller pools exercise the same loops
    # without spending the bulk of the seed run in the identical per-fragment constructor call.
    peds, vehicles = rng.choice([(90, 100), (1, 1), (12, 25), (4, 7)])
    fragments = peds + vehicles + 64
    for at, count in [(0x831D5388, peds), (0x82FB0700, vehicles)]:
        pool = c.big(16)
        _word(c, pool + 8, count)
        _word(c, at, pool)

    _word(c, 0x82FF541C, rng.getrandbits(32))
    _word(c, 0x82FF5418, rng.randrange(1, 1200))
    _word(c, 0x82FF5414, rng.randrange(1, 300))
    broad_phase = rng.choice([None, b'level', b'AxisSweep1', b'AXIS1', b'axisSweep3', b'axis3', b'unknown'])
    _word(c, 0x82FF5404, _text(c, broad_phase) if broad_phase is not None else 0)
    directory = rng.choice([None, b'update:/data/fragments', b'common:/alternate'])
    _word(c, 0x82FF5380, _text(c, directory) if directory is not None else 0)

    level, simulator, manager, entity = [c.big(size) for size in (0xB0, 0xC0, 0x400, 0x70)]
    _word(c, level + 0x98, rng.randrange(3))
    _word(c, simulator + 8, c.big(16))
    _word(c, simulator + 12, c.big(0x50))
    _word(c, 0x82B393A4, c.big(0x40))
    _word(c, 0x831C21D4, c.big(16))

    material, material_vt, entity_vt = c.big(16), c.big(0x14), c.big(8)
    _word(c, 0x831CC904, material)
    _word(c, material, material_vt)
    _word(c, material_vt + 4, _LOAD_MATERIALS)
    _word(c, material_vt + 0x10, _FIND_MATERIAL)
    _word(c, entity, entity_vt)
    _word(c, entity_vt + 4, _PLACE_ENTITY)

    pool = c.g.alloc(0x10 + 0xB0 * fragments)
    indices = c.g.alloc(4 * fragments)
    c.prefix = [level, simulator, manager, pool, indices, c.big(16), c.big(16), entity]
    # The value arguments are observable even when the subsystem routines are stubbed. Model their callback
    # results with distinct words per invocation so swapped or stale delegates fail the comparison.
    c.writes_seq = {
        _CALLBACK: [(0, off, [rng.getrandbits(32) for _ in range(8)]) for off in (0, 4, 8)],
        _EMPTY_CALLBACK: [(0, off, [rng.getrandbits(32) for _ in range(3)]) for off in (0, 4, 8, 12)],
    }
    # Keep tuning inputs finite (the game's fields are tunables) and make sure every word of the pending list changes.
    for at in (0x82AA457C, 0x82AA4580):
        c.put(at, pack('>f', rng.uniform(0.0, 6.0)))
    c.put(0x82FF2360, pack('>I', rng.getrandbits(32) | 1) * (1024 * 3))
    _word(c, 0x82B1AEF8, rng.getrandbits(32))


def physics_startup_prefix(_rng, c, _args):
    return c.prefix


FIXED = {addr: 0 for addr in CALLS if addr not in (_ALLOCATE, _FIND_MATERIAL)}
