"""
GF(2^128) Finite Field Arithmetic Module.
Conforms to NIST SP 800-38D (Galois/Counter Mode - GCM).

Irreducible polynomial:
    f(x) = x^128 + x^7 + x^2 + x + 1
    Represented as 0xe1000000000000000000000000000000 (standard reflected GHASH reduction polynomial).
"""

from typing import Union

# Reduction constant for GCM GHASH: x^128 + x^7 + x^2 + x + 1
R_INT = 0xe1000000000000000000000000000000
ONE_INT = 1 << 127


def gf_add(a: int, b: int) -> int:
    """Addition in GF(2^128) is bitwise XOR."""
    return a ^ b


def gf_mult(x: int, y: int) -> int:
    """Multiplication in GF(2^128) conforming to NIST SP 800-38D Algorithm 1."""
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R_INT
        else:
            v = v >> 1
    return z


def gf_square(x: int) -> int:
    """Squaring in GF(2^128)."""
    return gf_mult(x, x)


def gf_inv(a: int) -> int:
    """Field inversion via Fermat's Little Theorem: a^(2^128 - 2)."""
    if a == 0:
        raise ZeroDivisionError("Division by zero in GF(2^128)")
    res = ONE_INT
    base = a
    exp = (1 << 128) - 2
    while exp > 0:
        if exp & 1:
            res = gf_mult(res, base)
        base = gf_square(base)
        exp >>= 1
    return res


class GFElement:
    """An element of GF(2^128)."""

    __slots__ = ("val",)

    def __init__(self, val: Union[int, bytes, str, "GFElement"]):
        if isinstance(val, GFElement):
            self.val = val.val
        elif isinstance(val, int):
            self.val = val & ((1 << 128) - 1)
        elif isinstance(val, (bytes, bytearray)):
            if len(val) != 16:
                raise ValueError("GFElement bytes representation must be exactly 16 bytes")
            self.val = int.from_bytes(val, "big")
        elif isinstance(val, str):
            clean = val.removeprefix("0x")
            self.val = int(clean, 16) & ((1 << 128) - 1)
        else:
            raise TypeError(f"Cannot initialize GFElement from {type(val)}")

    def to_bytes(self) -> bytes:
        return self.val.to_bytes(16, "big")

    def to_hex(self) -> str:
        return f"{self.val:032x}"

    def __eq__(self, other) -> bool:
        if not isinstance(other, GFElement):
            other = GFElement(other)
        return self.val == other.val

    def __add__(self, other) -> "GFElement":
        if not isinstance(other, GFElement):
            other = GFElement(other)
        return GFElement(self.val ^ other.val)

    def __sub__(self, other) -> "GFElement":
        return self.__add__(other)

    def __mul__(self, other) -> "GFElement":
        if not isinstance(other, GFElement):
            other = GFElement(other)
        return GFElement(gf_mult(self.val, other.val))

    def __truediv__(self, other) -> "GFElement":
        if not isinstance(other, GFElement):
            other = GFElement(other)
        return GFElement(gf_mult(self.val, gf_inv(other.val)))

    def __pow__(self, exponent: int) -> "GFElement":
        if exponent < 0:
            return (self.__pow__(-exponent)).inverse()
        res = GFElement(ONE_INT)
        base = self
        while exponent > 0:
            if exponent & 1:
                res = res * base
            base = GFElement(gf_square(base.val))
            exponent >>= 1
        return res

    def inverse(self) -> "GFElement":
        return GFElement(gf_inv(self.val))

    def is_zero(self) -> bool:
        return self.val == 0

    def is_one(self) -> bool:
        return self.val == ONE_INT

    def __int__(self) -> int:
        return self.val

    def __repr__(self) -> str:
        return f"GFElement(0x{self.val:032x})"
