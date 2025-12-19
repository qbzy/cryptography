import unittest

from gf256 import GF256, is_irreducible_degree8, list_irreducible_degree8
from rijndael_core import Rijndael

def hx(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", "").replace("\n", ""))

class TestGF256(unittest.TestCase):
    def test_mul_known(self):
        gf = GF256(0x11B)
        self.assertEqual(gf.mul(0x57, 0x13), 0xFE)

    def test_irreducible_checks(self):
        self.assertTrue(is_irreducible_degree8(0x11B))
        polys = list_irreducible_degree8()
        self.assertIn(0x11B, polys)
        self.assertGreater(len(polys), 0)

class TestFIPS197Vectors(unittest.TestCase):
    def test_aes128_block_vector(self):
        # FIPS 197 Appendix C.1 :contentReference[oaicite:2]{index=2}
        key = hx("000102030405060708090a0b0c0d0e0f")
        pt  = hx("00112233445566778899aabbccddeeff")
        exp = hx("69c4e0d86a7b0430d8cdb78070b4c55a")

        c = Rijndael(key=key, block_bits=128, poly=0x11B)
        ct = c.encrypt_block(pt)
        self.assertEqual(ct, exp)
        self.assertEqual(c.decrypt_block(ct), pt)

    def test_aes192_block_vector(self):
        # FIPS 197 Appendix C.2 output = dda97c...7191 :contentReference[oaicite:3]{index=3}
        key = hx("000102030405060708090a0b0c0d0e0f1011121314151617")
        pt  = hx("00112233445566778899aabbccddeeff")
        exp = hx("dda97ca4864cdfe06eaf70a0ec0d7191")

        c = Rijndael(key=key, block_bits=128, poly=0x11B)
        ct = c.encrypt_block(pt)
        self.assertEqual(ct, exp)
        self.assertEqual(c.decrypt_block(ct), pt)

    def test_aes256_block_vector(self):
        # FIPS 197 Appendix C.3 output = 8ea2b7...6089 :contentReference[oaicite:4]{index=4}
        key = hx("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt  = hx("00112233445566778899aabbccddeeff")
        exp = hx("8ea2b7ca516745bfeafc49904b496089")

        c = Rijndael(key=key, block_bits=128, poly=0x11B)
        ct = c.encrypt_block(pt)
        self.assertEqual(ct, exp)
        self.assertEqual(c.decrypt_block(ct), pt)

if __name__ == "__main__":
    unittest.main()
