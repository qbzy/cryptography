from __future__ import annotations
from dataclasses import dataclass
from typing import List, Tuple

from gf256 import GF256
from sbox import RijndaelSBoxes

def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def _chunks(data: bytes, n: int):
    for i in range(0, len(data), n):
        yield data[i:i+n]

@dataclass
class Rijndael:
    key: bytes
    block_bits: int = 128
    poly: int = 0x11B

    def __post_init__(self):
        if self.block_bits not in (128, 192, 256):
            raise ValueError("block_bits must be 128, 192, or 256")
        if len(self.key) not in (16, 24, 32):
            raise ValueError("key length must be 16/24/32 bytes (128/192/256-bit)")

        self.Nb = self.block_bits // 32
        self.Nk = len(self.key) // 4
        self.Nr = max(self.Nb, self.Nk) + 6

        self.gf = GF256(self.poly)
        self.sbox, self.invsbox = RijndaelSBoxes(self.gf).build()
        self.round_keys = self._expand_key()

        # ShiftRow offsets from Rijndael spec Table 2. :contentReference[oaicite:4]{index=4}
        if self.Nb in (4, 6):
            self.C1, self.C2, self.C3 = 1, 2, 3
        elif self.Nb == 8:
            self.C1, self.C2, self.C3 = 1, 3, 4
        else:
            raise ValueError("Unsupported Nb")

    # ---------- State helpers (4 x Nb) ----------
    def _bytes_to_state(self, block: bytes) -> List[List[int]]:
        if len(block) != 4 * self.Nb:
            raise ValueError("bad block length")
        s = [[0] * self.Nb for _ in range(4)]
        for c in range(self.Nb):
            for r in range(4):
                s[r][c] = block[r + 4*c]
        return s

    def _state_to_bytes(self, s: List[List[int]]) -> bytes:
        out = bytearray(4 * self.Nb)
        for c in range(self.Nb):
            for r in range(4):
                out[r + 4*c] = s[r][c] & 0xFF
        return bytes(out)

    # ---------- Round ops ----------
    def _sub_bytes(self, s):
        for r in range(4):
            for c in range(self.Nb):
                s[r][c] = self.sbox[s[r][c]]
        return s

    def _inv_sub_bytes(self, s):
        for r in range(4):
            for c in range(self.Nb):
                s[r][c] = self.invsbox[s[r][c]]
        return s

    def _shift_rows(self, s):
        shifts = [0, self.C1, self.C2, self.C3]
        for r in range(1, 4):
            k = shifts[r] % self.Nb
            s[r] = s[r][k:] + s[r][:k]
        return s

    def _inv_shift_rows(self, s):
        shifts = [0, self.C1, self.C2, self.C3]
        for r in range(1, 4):
            k = shifts[r] % self.Nb
            s[r] = s[r][-k:] + s[r][:-k]
        return s

    def _mix_single_col(self, a0, a1, a2, a3):
        gf = self.gf
        # [02 03 01 01; 01 02 03 01; 01 01 02 03; 03 01 01 02]
        b0 = gf.mul(2, a0) ^ gf.mul(3, a1) ^ a2 ^ a3
        b1 = a0 ^ gf.mul(2, a1) ^ gf.mul(3, a2) ^ a3
        b2 = a0 ^ a1 ^ gf.mul(2, a2) ^ gf.mul(3, a3)
        b3 = gf.mul(3, a0) ^ a1 ^ a2 ^ gf.mul(2, a3)
        return b0 & 0xFF, b1 & 0xFF, b2 & 0xFF, b3 & 0xFF

    def _inv_mix_single_col(self, a0, a1, a2, a3):
        gf = self.gf
        # inverse matrix: 0e 0b 0d 09 etc.
        b0 = gf.mul(14, a0) ^ gf.mul(11, a1) ^ gf.mul(13, a2) ^ gf.mul(9, a3)
        b1 = gf.mul(9, a0) ^ gf.mul(14, a1) ^ gf.mul(11, a2) ^ gf.mul(13, a3)
        b2 = gf.mul(13, a0) ^ gf.mul(9, a1) ^ gf.mul(14, a2) ^ gf.mul(11, a3)
        b3 = gf.mul(11, a0) ^ gf.mul(13, a1) ^ gf.mul(9, a2) ^ gf.mul(14, a3)
        return b0 & 0xFF, b1 & 0xFF, b2 & 0xFF, b3 & 0xFF

    def _mix_columns(self, s):
        for c in range(self.Nb):
            s[0][c], s[1][c], s[2][c], s[3][c] = self._mix_single_col(
                s[0][c], s[1][c], s[2][c], s[3][c]
            )
        return s

    def _inv_mix_columns(self, s):
        for c in range(self.Nb):
            s[0][c], s[1][c], s[2][c], s[3][c] = self._inv_mix_single_col(
                s[0][c], s[1][c], s[2][c], s[3][c]
            )
        return s

    def _add_round_key(self, s, rk: bytes):
        # rk is 4*Nb bytes
        for c in range(self.Nb):
            for r in range(4):
                s[r][c] ^= rk[r + 4*c]
        return s

    # ---------- Key expansion ----------
    def _rot_word(self, w: bytes) -> bytes:
        return w[1:] + w[:1]

    def _sub_word(self, w: bytes) -> bytes:
        return bytes(self.sbox[b] for b in w)

    def _rcon(self, i: int) -> int:
        # Rcon[i] = 2^(i-1) in GF(2^8) with the configured polynomial
        x = 1
        for _ in range(i - 1):
            x = self.gf.mul(x, 2)
        return x

    def _expand_key(self) -> bytes:
        Nb, Nk, Nr = self.Nb, self.Nk, self.Nr
        w: List[bytes] = []
        for i in range(Nk):
            w.append(self.key[4*i:4*i+4])

        total_words = Nb * (Nr + 1)
        for i in range(Nk, total_words):
            temp = w[i - 1]
            if i % Nk == 0:
                temp = bytes([self._sub_word(self._rot_word(temp))[0] ^ self._rcon(i // Nk),
                              self._sub_word(self._rot_word(temp))[1],
                              self._sub_word(self._rot_word(temp))[2],
                              self._sub_word(self._rot_word(temp))[3]])
            elif Nk == 8 and (i % Nk) == 4:
                temp = self._sub_word(temp)
            w.append(bytes(a ^ b for a, b in zip(w[i - Nk], temp)))

        # pack round keys: (Nr+1) keys, each 4*Nb bytes
        rks = bytearray()
        for r in range(Nr + 1):
            for c in range(Nb):
                rks.extend(w[r*Nb + c])
        return bytes(rks)

    def get_round_key(self, r: int) -> bytes:
        n = 4 * self.Nb
        return self.round_keys[r*n:(r+1)*n]

    # ---------- Block API ----------
    @property
    def block_size(self) -> int:
        return 4 * self.Nb

    def encrypt_block(self, block: bytes) -> bytes:
        s = self._bytes_to_state(block)
        s = self._add_round_key(s, self.get_round_key(0))
        for r in range(1, self.Nr):
            s = self._sub_bytes(s)
            s = self._shift_rows(s)
            s = self._mix_columns(s)
            s = self._add_round_key(s, self.get_round_key(r))
        s = self._sub_bytes(s)
        s = self._shift_rows(s)
        s = self._add_round_key(s, self.get_round_key(self.Nr))
        return self._state_to_bytes(s)

    def decrypt_block(self, block: bytes) -> bytes:
        s = self._bytes_to_state(block)
        s = self._add_round_key(s, self.get_round_key(self.Nr))
        for r in range(self.Nr - 1, 0, -1):
            s = self._inv_shift_rows(s)
            s = self._inv_sub_bytes(s)
            s = self._add_round_key(s, self.get_round_key(r))
            s = self._inv_mix_columns(s)
        s = self._inv_shift_rows(s)
        s = self._inv_sub_bytes(s)
        s = self._add_round_key(s, self.get_round_key(0))
        return self._state_to_bytes(s)
