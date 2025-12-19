from __future__ import annotations
from dataclasses import dataclass
from typing import List, Tuple

def _poly_deg(p: int) -> int:
    return p.bit_length() - 1

def _poly_mod(a: int, m: int) -> int:
    # polynomial remainder over GF(2), both as bitmasks
    da, dm = _poly_deg(a), _poly_deg(m)
    while da >= dm and a:
        a ^= (m << (da - dm))
        da = _poly_deg(a) if a else -1
    return a

def _poly_gcd(a: int, b: int) -> int:
    while b:
        a, b = b, _poly_mod(a, b)
    return a

def _poly_mul(a: int, b: int) -> int:
    res = 0
    while b:
        if b & 1:
            res ^= a
        a <<= 1
        b >>= 1
    return res

def _poly_pow_x_2k_mod(mod: int, k: int) -> int:
    """
    Compute x^(2^k) mod mod, where x is polynomial 'x' (i.e., 0b10).
    Uses repeated squaring in GF(2)[x] / (mod).
    """
    x = 0b10
    r = x
    for _ in range(k):
        r = _poly_mod(_poly_mul(r, r), mod)
    return r

def is_irreducible_degree8(mod: int) -> bool:
    """
    Rabin irreducibility test for degree 8 binary polynomials.
    Requires mod to be degree 8 and monic.
    """
    if _poly_deg(mod) != 8:
        return False
    if (mod & 1) == 0:  # constant term must be 1 for irreducible over GF(2)
        return False

    # check gcd(x^(2^i) - x, mod) == 1 for i=1..4, and x^(2^8) == x (mod mod)
    x = 0b10
    for i in range(1, 5):
        xp = _poly_pow_x_2k_mod(mod, i)
        g = _poly_gcd(mod, xp ^ x)
        if g != 1:
            return False
    xp8 = _poly_pow_x_2k_mod(mod, 8)
    return xp8 == x

def list_irreducible_degree8() -> List[int]:
    """
    Enumerate all irreducible degree-8 polynomials over GF(2) as 9-bit ints.
    Example: AES uses 0x11B (x^8 + x^4 + x^3 + x + 1).
    """
    out: List[int] = []
    # monic degree 8 => bit 8 set; constant term 1 => bit0 set
    for low in range(0, 1 << 8):
        p = (1 << 8) | low
        if (p & 1) == 0:
            continue
        if is_irreducible_degree8(p):
            out.append(p)
    return out

@dataclass(frozen=True)
class GF256:
    """
    GF(2^8) arithmetic parameterized by an irreducible polynomial mod (degree 8).
    mod is a 9-bit int with the x^8 term included (e.g., 0x11B).
    """
    mod: int = 0x11B

    def __post_init__(self):
        if not is_irreducible_degree8(self.mod):
            raise ValueError(f"Polynomial {hex(self.mod)} is not irreducible degree-8 over GF(2).")

    def add(self, a: int, b: int) -> int:
        return (a ^ b) & 0xFF

    def xtime(self, a: int) -> int:
        a &= 0xFF
        a <<= 1
        if a & 0x100:
            a ^= self.mod
        return a & 0xFF

    def mul(self, a: int, b: int) -> int:
        a &= 0xFF
        b &= 0xFF
        res = 0
        while b:
            if b & 1:
                res ^= a
            a = self.xtime(a)
            b >>= 1
        return res & 0xFF

    def pow(self, a: int, e: int) -> int:
        a &= 0xFF
        res = 1
        while e > 0:
            if e & 1:
                res = self.mul(res, a)
            a = self.mul(a, a)
            e >>= 1
        return res & 0xFF

    def inv(self, a: int) -> int:
        a &= 0xFF
        if a == 0:
            return 0
        # a^(2^8-2) = a^254
        return self.pow(a, 254)
