"""ppcrun's signed divide / remainder are exact on 64-bit values (checker audit 2 L20: float `/` and math.fmod lost
the low bits past 2**53, so divd / modsd answers could differ from the hardware's).

Run: python tools/xbox360-re/test_ppcrun_div.py      (no game image needed)
"""
import math, random

from ppcrun import _tdiv, _trem

big = 2**62 + 1
assert _tdiv(big, 1) == big and _trem(big, 3) == 2          # float division gives 2**62 and 0 here
assert _tdiv(-7, 2) == -3 and _trem(-7, 2) == -1            # truncates toward zero, remainder takes the dividend's sign
assert _tdiv(7, -2) == -3 and _trem(7, -2) == 1
rng = random.Random(1)
for _ in range(10000):
    x, y = rng.randrange(-2**31, 2**31), rng.randrange(-2**31, 2**31) or 1
    assert _tdiv(x, y) == int(x / y) and _trem(x, y) == int(math.fmod(x, y)), (x, y)
print('test_ppcrun_div: ok')
