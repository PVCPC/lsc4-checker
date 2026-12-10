"""Live player, object pool and skeleton plants for 0x82359DF8."""
from struct import pack

_RELEASE, _PLACE = 0x82657F98, 0x82140000
_PREPARE, _UPDATE = 0x823D0830, 0x8244C920
_SKELETON, _INDEX, _MATRIX = 0x8217DB60, 0x8247DD10, 0x8217DBE0
_CALLS = {_RELEASE: (2, 0), _PLACE: (4, 0), _PREPARE: (1, 0), _UPDATE: (1, 0),
          _SKELETON: (1, 0), _INDEX: (2, 0), _MATRIX: (2, 0)}
_EDGE_LANES = [0x80000000, 1, 0x80000002, 0x7F800000, 0xFF800000, 0x7FA23123, 0xFFC51234]


def _word(c, addr, value):
    c.put(addr, pack('>I', value & 0xFFFFFFFF))


def seed_legacy_ped(_rng, c, _args):
    # The original chains can select any shared block as the ped. A ped and every object
    # pool slot have a vtable. Leave model values, matrix contents and scripted answers random.
    pool = c.g.r32(0x82DE5A50)
    # In the shared-block fixture, a prop slot can overlap the intelligence's ped link.
    # Preserve the drawn object data in separate storage, as the real object pool does.
    old_items = c.g.r32(pool)
    items = c.g.alloc(8 * 0x40)
    c.put(items, c.g.read(old_items, 8 * 0x40))
    _word(c, pool, items)
    slots = [items + 0x40 * slot for slot in range(8)]
    c.keep_words = set(c.blocks + slots)
    for address in c.keep_words:
        _word(c, address, c.vt)
    _seed_skeleton(c)
    c.matrices = [c.big(0x40) for _ in range(12)]


def finish_legacy_ped(_rng, c, args):
    # Both original chains use +0x40. When they pick different blocks, only one has
    # a seeded held handle and the other can accidentally address outside the pool.
    ped = c.g.r32(args[0] + 0x40)
    held = c.g.r32(ped + 0xE10)
    if held != 0xFFFFFFFF and held >> 8 >= 8:
        _word(c, ped + 0xE10, held & 0x7FF)
    return ()


def _seed_skeleton(c):
    skeleton, bones = c.big(0x10), c.big(0x10)
    _word(c, skeleton + 4, bones)
    c.fixed_answers = {_SKELETON: skeleton}


def _matrices(_rng, c, _args):
    return c.matrices


LEGACY_MATRICES = {_MATRIX: ('distinct', _matrices)}


def _finish_plant(_rng, c, args):
    # The legacy field chains are laid out after the builder. Keep them seeded but attach the
    # complete ped (or a null link) once the fixture is ready to run.
    _word(c, args[0] + 0x40, c.ped)
    return ()


def _build(mode):
    def build(rng, c, args):
        c.matrices = []
        c.ped = 0
        if mode == 'no ped':
            return
        ped = c.ped = c.big(0xE20)
        slot, generation, stride = rng.randrange(3), rng.randrange(1, 127), 0x100
        items = c.big(3 * stride)
        prop = items + slot * stride
        ped_vt, prop_vt = c.big(0x134), c.big(0x10)
        _word(c, ped, ped_vt)
        _word(c, prop, prop_vt)
        _word(c, ped_vt + 0x130, _RELEASE)
        _word(c, prop_vt + 8, _PLACE)
        c.put(ped + 0x211, b'\x01')

        handle = (slot << 8) | generation
        current = -1 if mode in ('empty', 'saved') else handle
        _word(c, ped + 0xE10, current)
        _word(c, 0x82AA0E78, handle if mode == 'saved' else -1)
        paused = rng.choice((0, 1, 0x100)) if mode == 'empty' else (rng.choice((1, 0x100)) if mode == 'saved' else 0)
        c.put(0x82C6C2C1, pack('>H', paused))

        pool, flags = c.big(0x20), c.big(0x10)
        _word(c, 0x82DE5A50, pool)
        _word(c, pool, items)
        _word(c, pool + 4, flags)
        _word(c, pool + 12, stride)
        c.put(flags + slot, bytes([generation ^ (mode == 'stale')]))
        model = rng.randrange(-32768, 32768)
        _word(c, 0x82A9A1BC, model + (mode == 'wrong model'))
        c.put(prop + 0x2E, pack('>h', model))

        def lanes(addr, n):
            for i in range(n):
                bits = pack('>f', rng.uniform(-12, 12))
                if mode == 'edge pose' and rng.random() < 0.3:
                    bits = pack('>I', rng.choice(_EDGE_LANES))
                c.put(addr + i * 4, bits)

        c.put(0x82AA0D4C, bytes([rng.choice((0, 1))]))
        lanes(0x82AA0D90, 20)
        c.put(0x82AA0E74, pack('>f', rng.uniform(-2, 2)))
        for addr, lane in [(0x831AB780, float('inf')), (0x82B071B0, 0.5), (0x82B071A0, 1.0)]:
            c.put(addr, pack('>4f', *([lane] * 4)))

        matrix = c.big(0x40)
        lanes(matrix, 16)
        _word(c, ped + 0x20, matrix)
        _seed_skeleton(c)
        c.matrices = [c.big(0x40) for _ in range(12)]
        for matrix in c.matrices:
            lanes(matrix, 16)
            if mode == 'zero length':
                # With hand offsets disabled, the two positions coincide regardless of lookup order.
                c.put(matrix + 0x30, pack('>4f', 1.0, -2.0, 3.0, 1.0))
        if mode == 'zero length':
            c.put(0x82AA0D4C, b'\0')
    return build


def held_prop_plants():
    plants = []
    modes = ('no ped', 'empty', 'stale', 'wrong model', 'saved', 'missing bones', 'edge pose', 'zero length')
    missing_ids = (1219, 15122, 15120, 15121, 1232, 15093, 15091, 15092, 1216, 15137, 1223, 15108)
    for mode in (*modes, *missing_ids):
        indices = [-1, 0, 1, 7] if mode == 'missing bones' else [0, 1, 7]
        case = dict(build=_build(mode), answer_prefix=_finish_plant, calls=_CALLS, show_mem={_PLACE: [(4, 16)]},
                    answer_each={_INDEX: indices, _MATRIX: ('distinct', _matrices)},
                    no_writes_for={_RELEASE: 'The reset changes the held handle, not the ped vtable or transform.',
                                   _PREPARE: 'Pose preparation does not change the ped vtable.',
                                   _PLACE: 'The placement arguments do not expose the prop vtable or caller position for writes.',
                                   _UPDATE: 'The post-placement update does not replace the prop vtable.'})
        if isinstance(mode, int):
            case['answer_if'] = {_INDEX: (1, mode, 0xFFFFFFFF)}
        plants.append(case)
    return plants
