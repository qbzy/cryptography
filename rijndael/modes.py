# modes.py
from __future__ import annotations
from dataclasses import dataclass
from typing import Literal, Optional, Iterable, List, Tuple
import secrets

from rijndael_core import Rijndael, _xor_bytes
from padding import pad, unpad, PaddingName

ModeName = Literal["ecb", "cbc", "pcbc", "cfb", "ofb", "ctr", "rd"]

def _inc_counter(block: bytes, add: int, mod_bits: int) -> bytes:
    m = 1 << mod_bits
    x = int.from_bytes(block, "big")
    x = (x + add) % m
    return x.to_bytes(len(block), "big")

def encrypt_bytes(cipher: Rijndael, data: bytes, mode: ModeName,
                  padding: Optional[PaddingName] = "pkcs7",
                  iv: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """
    Returns (ciphertext, iv_used). For ECB iv_used=b"".
    For stream-like modes (cfb/ofb/ctr) padding is ignored and partial tail is supported.
    """
    bs = cipher.block_size

    if mode == "ecb":
        if padding is None:
            raise ValueError("ECB requires padding (or handle full blocks yourself)")
        pt = pad(data, bs, padding)
        out = bytearray()
        for blk in (pt[i:i+bs] for i in range(0, len(pt), bs)):
            out += cipher.encrypt_block(blk)
        return bytes(out), b""

    if mode in ("cbc", "pcbc", "cfb", "ofb", "ctr", "rd"):
        if iv is None:
            iv = secrets.token_bytes(bs)
        if len(iv) != bs:
            raise ValueError("IV length must equal block size")
    else:
        raise ValueError("unknown mode")

    if mode == "cbc":
        if padding is None:
            raise ValueError("CBC requires padding")
        pt = pad(data, bs, padding)
        prev = iv
        out = bytearray()
        for blk in (pt[i:i+bs] for i in range(0, len(pt), bs)):
            x = _xor_bytes(blk, prev)
            c = cipher.encrypt_block(x)
            out += c
            prev = c
        return bytes(out), iv

    if mode == "pcbc":
        if padding is None:
            raise ValueError("PCBC requires padding")
        pt = pad(data, bs, padding)
        prev_p = iv
        prev_c = iv
        out = bytearray()
        for blk in (pt[i:i+bs] for i in range(0, len(pt), bs)):
            x = _xor_bytes(_xor_bytes(blk, prev_p), prev_c)
            c = cipher.encrypt_block(x)
            out += c
            prev_p, prev_c = blk, c
        return bytes(out), iv

    if mode == "cfb":
        prev = iv
        out = bytearray()
        i = 0
        while i < len(data):
            ks = cipher.encrypt_block(prev)
            take = min(bs, len(data) - i)
            seg = data[i:i+take]
            cseg = _xor_bytes(seg, ks[:take])
            out += cseg
            # full-block CFB: next prev is ciphertext block (padded with itself if partial tail doesn't matter)
            prev = (cseg + prev[take:]) if take < bs else cseg
            i += take
        return bytes(out), iv

    if mode == "ofb":
        prev = iv
        out = bytearray()
        i = 0
        while i < len(data):
            prev = cipher.encrypt_block(prev)
            take = min(bs, len(data) - i)
            seg = data[i:i+take]
            out += _xor_bytes(seg, prev[:take])
            i += take
        return bytes(out), iv

    if mode == "ctr":
        ctr = iv
        out = bytearray()
        i = 0
        block_index = 0
        while i < len(data):
            ks = cipher.encrypt_block(ctr)
            take = min(bs, len(data) - i)
            out += _xor_bytes(data[i:i+take], ks[:take])
            block_index += 1
            ctr = _inc_counter(ctr, 1, cipher.block_bits)
            i += take
        return bytes(out), iv

    if mode == "rd":
        # Random Delta: interpret iv as Initial; delta is last min(8, bs//2) bytes (like описания для AES-128). :contentReference[oaicite:6]{index=6}
        if padding is None:
            raise ValueError("RD requires padding (block mode)")
        pt = pad(data, bs, padding)
        delta_len = min(8, bs // 2)
        delta = int.from_bytes(iv[-delta_len:], "big")
        if delta == 0:
            delta = 1
        out = bytearray()
        for bi, blk in enumerate(pt[i:i+bs] for i in range(0, len(pt), bs)):
            tweak = _inc_counter(iv, bi * delta, cipher.block_bits)
            c = cipher.encrypt_block(_xor_bytes(blk, tweak))
            out += c
        return bytes(out), iv

    raise ValueError("unreachable")

def decrypt_bytes(cipher: Rijndael, data: bytes, mode: ModeName,
                  padding: Optional[PaddingName] = "pkcs7",
                  iv: Optional[bytes] = None) -> bytes:
    bs = cipher.block_size

    if mode == "ecb":
        if padding is None:
            raise ValueError("ECB requires padding")
        if len(data) % bs != 0:
            raise ValueError("bad ciphertext length")
        out = bytearray()
        for blk in (data[i:i+bs] for i in range(0, len(data), bs)):
            out += cipher.decrypt_block(blk)
        return unpad(bytes(out), bs, padding)

    if iv is None:
        raise ValueError("IV required for this mode")
    if len(iv) != bs:
        raise ValueError("IV length must equal block size")

    if mode == "cbc":
        if padding is None:
            raise ValueError("CBC requires padding")
        if len(data) % bs != 0:
            raise ValueError("bad ciphertext length")
        prev = iv
        out = bytearray()
        for blk in (data[i:i+bs] for i in range(0, len(data), bs)):
            p = _xor_bytes(cipher.decrypt_block(blk), prev)
            out += p
            prev = blk
        return unpad(bytes(out), bs, padding)

    if mode == "pcbc":
        if padding is None:
            raise ValueError("PCBC requires padding")
        if len(data) % bs != 0:
            raise ValueError("bad ciphertext length")
        prev_p = iv
        prev_c = iv
        out = bytearray()
        for blk in (data[i:i+bs] for i in range(0, len(data), bs)):
            p = _xor_bytes(_xor_bytes(cipher.decrypt_block(blk), prev_p), prev_c)
            out += p
            prev_p, prev_c = p, blk
        return unpad(bytes(out), bs, padding)

    if mode == "cfb":
        prev = iv
        out = bytearray()
        i = 0
        while i < len(data):
            ks = cipher.encrypt_block(prev)
            take = min(bs, len(data) - i)
            cseg = data[i:i+take]
            pseg = _xor_bytes(cseg, ks[:take])
            out += pseg
            prev = (cseg + prev[take:]) if take < bs else cseg
            i += take
        return bytes(out)

    if mode == "ofb":
        prev = iv
        out = bytearray()
        i = 0
        while i < len(data):
            prev = cipher.encrypt_block(prev)
            take = min(bs, len(data) - i)
            out += _xor_bytes(data[i:i+take], prev[:take])
            i += take
        return bytes(out)

    if mode == "ctr":
        ctr = iv
        out = bytearray()
        i = 0
        while i < len(data):
            ks = cipher.encrypt_block(ctr)
            take = min(bs, len(data) - i)
            out += _xor_bytes(data[i:i+take], ks[:take])
            ctr = _inc_counter(ctr, 1, cipher.block_bits)
            i += take
        return bytes(out)

    if mode == "rd":
        if padding is None:
            raise ValueError("RD requires padding")
        if len(data) % bs != 0:
            raise ValueError("bad ciphertext length")
        delta_len = min(8, bs // 2)
        delta = int.from_bytes(iv[-delta_len:], "big")
        if delta == 0:
            delta = 1
        out = bytearray()
        for bi, blk in enumerate(data[i:i+bs] for i in range(0, len(data), bs)):
            tweak = _inc_counter(iv, bi * delta, cipher.block_bits)
            p = _xor_bytes(cipher.decrypt_block(blk), tweak)
            out += p
        return unpad(bytes(out), bs, padding)

    raise ValueError("unknown mode")
