# tests_selfcheck.py
from __future__ import annotations

from gf256 import GF256, is_irreducible_degree8, list_irreducible_degree8
from rijndael_core import Rijndael
from modes import encrypt_bytes, decrypt_bytes

def hx(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", ""))

def test_gf_mul():
    gf = GF256(0x11B)
    assert gf.mul(0x57, 0x13) == 0xFE

def test_irreducibles():
    assert is_irreducible_degree8(0x11B)
    polys = list_irreducible_degree8()
    assert 0x11B in polys
    assert len(polys) > 0

def test_aes128_fips_vector():
    key = hx("000102030405060708090a0b0c0d0e0f")
    pt  = hx("00112233445566778899aabbccddeeff")
    exp = hx("69c4e0d86a7b0430d8cdb78070b4c55a")

    c = Rijndael(key=key, block_bits=128, poly=0x11B)
    ct = c.encrypt_block(pt)
    assert ct == exp
    rt = c.decrypt_block(ct)
    assert rt == pt

def test_modes_roundtrip():
    key = bytes(range(16))
    c = Rijndael(key=key, block_bits=128, poly=0x11B)
    msg = b"hello world!!! this is a test message...."

    for mode in ["ecb","cbc","pcbc","cfb","ofb","ctr","rd"]:
        if mode in ("ecb","cbc","pcbc","rd"):
            ct, iv = encrypt_bytes(c, msg, mode=mode, padding="pkcs7", iv=None)
            pt = decrypt_bytes(c, ct, mode=mode, padding="pkcs7", iv=(iv if mode!="ecb" else None))
        else:
            ct, iv = encrypt_bytes(c, msg, mode=mode, padding=None, iv=None)
            pt = decrypt_bytes(c, ct, mode=mode, padding=None, iv=iv)
        assert pt == msg

if __name__ == "__main__":
    test_gf_mul()
    test_irreducibles()
    test_aes128_fips_vector()
    test_modes_roundtrip()
    print("OK: all self-checks passed.")
