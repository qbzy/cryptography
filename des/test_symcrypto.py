# -*- coding: utf-8 -*-
import os
import tempfile
import unittest

import symcrypto as sc


class TestDES(unittest.TestCase):
    def test_des_known_vector(self):
        # Classic DES vector:
        # Key: 133457799BBCDFF1
        # PT : 0123456789ABCDEF
        # CT : 85E813540F0AB405
        key = bytes.fromhex("133457799BBCDFF1")
        pt = bytes.fromhex("0123456789ABCDEF")
        ct_expected = bytes.fromhex("85E813540F0AB405")
        des = sc.DES(key)
        ct = des.encrypt_block(pt)
        self.assertEqual(ct, ct_expected)
        self.assertEqual(des.decrypt_block(ct), pt)

    def test_3des_vector_from_nist_sp800_67(self):
        # From NIST SP 800-67 (Appendix B.1, ECB example):
        # Key1=0123456789ABCDEF
        # Key2=23456789ABCDEF01
        # Key3=456789ABCDEF0123
        # P1="The quic"=5468652071756663
        # C1=A826FD8CE53B855F
        key = bytes.fromhex("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123")
        pt = bytes.fromhex("5468652071756663")
        ct_expected = bytes.fromhex("A826FD8CE53B855F")
        tdes = sc.TripleDES(key)
        self.assertEqual(tdes.encrypt_block(pt), ct_expected)
        self.assertEqual(tdes.decrypt_block(ct_expected), pt)


class TestPadding(unittest.TestCase):
    def test_pkcs7_roundtrip(self):
        pad = sc.PKCS7Padding()
        bs = 8
        for n in [0, 1, 7, 8, 9, 15, 16, 17]:
            data = bytes(range(n))
            padded = pad.pad(data, bs)
            self.assertEqual(len(padded) % bs, 0)
            self.assertEqual(pad.unpad(padded, bs), data)

    def test_x923_roundtrip(self):
        pad = sc.AnsiX923Padding()
        bs = 16
        data = b"hello"
        padded = pad.pad(data, bs)
        self.assertEqual(pad.unpad(padded, bs), data)


class TestModesRoundtrip(unittest.TestCase):
    def _roundtrip(self, algo, key, mode, padding=None, iv=None):
        cipher = sc.make_algorithm(algo, key)
        pad_obj = sc.PADDING_MAP.get(padding) if padding else None
        # random bytes including zeros
        pt = os.urandom(123)
        if mode in ("ecb","cbc","pcbc"):
            ct = sc.crypt_data(cipher, pt, mode=mode, encrypt=True, iv=iv, padding=pad_obj, workers=4)
            rt = sc.crypt_data(cipher, ct, mode=mode, encrypt=False, iv=iv, padding=pad_obj, workers=4)
        else:
            if iv is None:
                iv = os.urandom(cipher.block_size)
            ct = sc.crypt_data(cipher, pt, mode=mode, encrypt=True, iv=iv, padding=None, workers=4,
                               random_delta_key=(os.urandom(32) if mode=="random_delta" else None))
            rt = sc.crypt_data(cipher, ct, mode=mode, encrypt=False, iv=iv, padding=None, workers=4,
                               random_delta_key=(os.urandom(32) if mode=="random_delta" else None))
            # For random_delta we used random key twice; can't roundtrip. Handle separately.
        return pt, ct, rt

    def test_modes_des(self):
        key = bytes.fromhex("133457799BBCDFF1")
        des = sc.DES(key)
        bs = des.block_size
        iv = os.urandom(bs)

        for mode in ("ecb","cbc","pcbc"):
            pad = sc.PKCS7Padding()
            pt = os.urandom(111)
            ct = sc.crypt_data(des, pt, mode=mode, encrypt=True, iv=iv if mode!="ecb" else None, padding=pad)
            rt = sc.crypt_data(des, ct, mode=mode, encrypt=False, iv=iv if mode!="ecb" else None, padding=pad)
            self.assertEqual(rt, pt)

        for mode in ("cfb","ofb","ctr"):
            pt = os.urandom(111)
            ct = sc.crypt_data(des, pt, mode=mode, encrypt=True, iv=iv, padding=None)
            rt = sc.crypt_data(des, ct, mode=mode, encrypt=False, iv=iv, padding=None)
            self.assertEqual(rt, pt)

    def test_random_delta_roundtrip(self):
        key = bytes.fromhex("133457799BBCDFF1")
        des = sc.DES(key)
        iv = os.urandom(des.block_size)
        km = os.urandom(32)
        pt = os.urandom(111)
        ct = sc.crypt_data(des, pt, mode="random_delta", encrypt=True, iv=iv, random_delta_key=km)
        rt = sc.crypt_data(des, ct, mode="random_delta", encrypt=False, iv=iv, random_delta_key=km)
        self.assertEqual(rt, pt)


class TestFileAPI(unittest.TestCase):
    def test_encrypt_decrypt_file_sync(self):
        key = bytes.fromhex("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123")
        data = os.urandom(50000)

        with tempfile.TemporaryDirectory() as td:
            p_in = os.path.join(td, "in.bin")
            p_enc = os.path.join(td, "in.bin.enc")
            p_out = os.path.join(td, "out.bin")
            with open(p_in, "wb") as f:
                f.write(data)

            sc.encrypt_file_sync(
                p_in, p_enc,
                algorithm="3des",
                key=key,
                mode="cbc",
                padding="pkcs7",
                workers=4,
                chunk_size=4096,
            )
            sc.decrypt_file_sync(
                p_enc, p_out,
                key=key,
                workers=4,
                chunk_size=4096,
            )

            with open(p_out, "rb") as f:
                out = f.read()
            self.assertEqual(out, data)


if __name__ == "__main__":
    unittest.main()
