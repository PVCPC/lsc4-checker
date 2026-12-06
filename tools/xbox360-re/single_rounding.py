"""Round exact finite rationals to IEEE binary32, nearest with ties to even.

Prepared as F6c29b; ppcrun's `Xex._to_single` (its fmadds and the checks
that round with it) uses it since F6c29a. A zero Fraction has no sign and
produces +0; the interpreter keeps its separate exact-zero sign handling.
"""
from fractions import Fraction
import struct


def _nearest_integer(numerator, denominator):
    quotient, remainder = divmod(numerator, denominator)
    twice = remainder * 2
    return quotient + (twice > denominator or (twice == denominator and quotient & 1))


def binary32_bits(exact):
    """Return the rounded bits, including signed underflow zero and overflow."""
    exact = Fraction(exact)
    if not exact:
        return 0
    sign = 0x80000000 if exact < 0 else 0
    numerator = abs(exact.numerator)
    denominator = exact.denominator
    exponent = numerator.bit_length() - denominator.bit_length()
    if exponent >= 0:
        if numerator < denominator << exponent:
            exponent -= 1
    elif numerator << -exponent < denominator:
        exponent -= 1

    if exponent > 127:
        return sign | 0x7F800000
    if exponent < -150:
        return sign
    if exponent < -126:
        # Subnormal spacing is fixed at 2^-149. Rounding may reach the
        # minimum normal, whose encoding is exactly the integer 2^23.
        significand = _nearest_integer(numerator << 149, denominator)
        return sign | significand

    shift = 23 - exponent
    if shift >= 0:
        significand = _nearest_integer(numerator << shift, denominator)
    else:
        significand = _nearest_integer(numerator, denominator << -shift)
    if significand == 1 << 24:
        significand >>= 1
        exponent += 1
    if exponent > 127:
        return sign | 0x7F800000
    return sign | ((exponent + 127) << 23) | (significand - (1 << 23))


def to_single(exact):
    """Return a Python float containing the exact rounded binary32 value."""
    return struct.unpack('>f', binary32_bits(exact).to_bytes(4, 'big'))[0]
