#!/usr/bin/env python3
# Which checked functions the checks only half test (board row Z4a): a function is `weak` when one of its conditional
# branches that the checks ran only ever went one way, so part of it was never compared with ours; `strong` when every
# conditional branch they ran went both ways. Read from what ppcrun.py kept with PPCRUN_COVERAGE=<folder> set while the
# checks ran (one line per instruction and way: address, 1 when it went on to the next instruction). Only branches
# that ran count, so data between functions is never taken for code. A function no ppcrun run reached (a check against
# a recording of the game) gets no verdict.
#   PPCRUN_COVERAGE=/tmp/cov python3 checks/<check>.py ...     (every check, then)
#   GTA4_IMAGE=<image> python3 coverage.py /tmp/cov            writes rust/docs/function-index/coverage.csv
# A branch that can only ever go one way (the compiled code repeats a test already made, so no input reaches the other
# way) is listed with its reason in one_way_branches.csv; it counts as tested both ways.
import csv, os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(HERE, '..', '..', 'rust', 'docs', 'function-index')
BASE = 0x82000000


def conditional(w):
    """True for bc / bclr / bcctr whose BO does not say branch always."""
    op, bo = w >> 26, (w >> 21) & 31
    return (op == 16 or (op == 19 and (w >> 1) & 0x3FF in (16, 528))) and bo & 0x14 != 0x14


def main():
    folder = sys.argv[1]
    image = open(os.environ['GTA4_IMAGE'], 'rb').read()
    ways = {}                                   # address -> {True, False}: went on to the next instruction or not
    for name in os.listdir(folder):
        for line in open(os.path.join(folder, name)):
            pc, on = line.split()
            ways.setdefault(int(pc, 16), set()).add(on == '1')
    one_way = {int(r['branch'], 16) for r in csv.DictReader(open(os.path.join(INDEX, 'one_way_branches.csv'), encoding='utf-8'))}
    out = []
    for r in csv.DictReader(open(os.path.join(INDEX, 'functions.csv'), encoding='utf-8')):
        a, n = int(r['address'], 16), int(r['size'] or 0)
        ran = [pc for pc in range(a, a + n, 4) if pc in ways]
        if not ran:
            continue
        br = [pc for pc in ran if conditional(struct.unpack_from('>I', image, pc - BASE)[0])]
        both = sum(len(ways[pc]) == 2 or pc in one_way for pc in br)
        out.append((r['address'], len(ran), n // 4, len(br), both, 'strong' if both == len(br) else 'weak'))
    with open(os.path.join(INDEX, 'coverage.csv'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('address,ran,instructions,branches,both_ways,verdict\n')
        f.writelines(','.join(map(str, o)) + '\n' for o in out)
    weak = sum(o[5] == 'weak' for o in out)
    print(f'{len(out):,} functions ran: {len(out) - weak:,} strong, {weak:,} weak')


if __name__ == '__main__':
    assert conditional(0x4182000C) and not conditional(0x4280000C) and conditional(0x4D9E0020) and not conditional(0x4E800020)
    main()
