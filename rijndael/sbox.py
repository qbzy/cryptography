from __future__ import annotations
from dataclasses import dataclass
from typing import List, Tuple
from gf256 import GF256

def _rotl8(x: int, n: int) -> int:
    x &= 0xFF
    return ((x << n) | (x >> (8 - n))) & 0xFF

@dataclass(frozen=True)
class RijndaelSBoxes:
    gf: GF256

    def build(self) -> Tuple[List[int], List[int]]:
        sbox = [0] * 256
        invs = [0] * 256
        for a in range(256):
            inv = self.gf.inv(a)
            # Rijndael affine transform: y = inv ^ rot(inv,1)^rot(inv,2)^rot(inv,3)^rot(inv,4) ^ 0x63
            y = inv ^ _rotl8(inv, 1) ^ _rotl8(inv, 2) ^ _rotl8(inv, 3) ^ _rotl8(inv, 4) ^ 0x63
            y &= 0xFF
            sbox[a] = y
            invs[y] = a
        return sbox, invs
