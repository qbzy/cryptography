import unittest
import os

from rijndael_core import Rijndael
from padding import pad, unpad
from modes import encrypt_bytes, decrypt_bytes

class TestPadding(unittest.TestCase):
    def test_pkcs7_roundtrip(self):
        bs = 16
        data = b"abc"
        p = pad(data, bs, "pkcs7")
        self.assertEqual(len(p) % bs, 0)
        self.assertEqual(unpad(p, bs, "pkcs7"), data)

    def test_x923_roundtrip(self):
        bs = 16
        data = b"hello" * 3
        p = pad(data, bs, "x923")
        self.assertEqual(unpad(p, bs, "x923"), data)

    def test_iso10126_roundtrip(self):
        bs = 16
        data = b"\x00\x01\x02" * 7
        p = pad(data, bs, "iso10126")
        self.assertEqual(unpad(p, bs, "iso10126"), data)

class TestModes(unittest.TestCase):
    def setUp(self):
        self.key = bytes(range(16))
        self.c = Rijndael(key=self.key, block_bits=128, poly=0x11B)

    def test_modes_roundtrip(self):
        msg = b"hello world!!! this is a test message...." * 10

        # block-modes with padding
        for mode in ["ecb", "cbc", "pcbc", "rd"]:
            ct, iv = encrypt_bytes(self.c, msg, mode=mode, padding="pkcs7", iv=None)
            pt = decrypt_bytes(self.c, ct, mode=mode, padding="pkcs7", iv=(iv if mode != "ecb" else None))
            self.assertEqual(pt, msg)

        # stream-like modes (no padding)
        for mode in ["cfb", "ofb", "ctr"]:
            ct, iv = encrypt_bytes(self.c, msg, mode=mode, padding=None, iv=None)
            pt = decrypt_bytes(self.c, ct, mode=mode, padding=None, iv=iv)
            self.assertEqual(pt, msg)

if __name__ == "__main__":
    unittest.main()
