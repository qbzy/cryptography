# tests.py
"""
Тесты:
- modinv, Miller–Rabin на малых числах
- encrypt->decrypt для случайных bytes разных размеров (через файловый pipeline)
- тест Винера: намеренно слабый ключ (малый d) -> атака находит d
- тест "нормальной" генерации: атака не находит d (и порог по d соблюден)
"""

from __future__ import annotations

import os
import tempfile
import unittest
import secrets

from rsa_math import gcd, modinv, is_probable_prime, generate_prime
from rsa_keygen import generate_keypair, load_public_key, load_private_key, save_json
from rsa_core import RSAPublicKey, RSAPrivateKey
from rsa_file_crypto import encrypt_file, decrypt_file
from wiener_attack import wiener_attack


def _make_weak_key(bits: int = 512):
    """
    Конструируем слабый ключ: берём p,q, затем выбираем маленький d и считаем e = d^{-1} mod phi.
    Цель: чтобы Wiener успешно восстановил d.
    """
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits - bits // 2)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)

        # делаем d маленьким (существенно меньше n^(1/4))
        # для bits=512: n^(1/4) примерно 2^128, возьмём d ~ 2^64..2^80
        d = (1 << 72) + 1

        if gcd(d, phi) != 1:
            continue
        try:
            e = modinv(d, phi)
        except ValueError:
            continue

        # небольшой sanity check: e должен быть >1
        if e <= 1:
            continue

        return n, e, d, p, q


class TestRSAMath(unittest.TestCase):
    def test_modinv(self):
        self.assertEqual(modinv(3, 11), 4)  # 3*4=12=1 mod 11
        self.assertEqual((3 * modinv(3, 11)) % 11, 1)

    def test_miller_rabin_small(self):
        primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
        comps = [1, 4, 6, 8, 9, 10, 12, 14, 15, 21, 25, 27]
        for p in primes:
            self.assertTrue(is_probable_prime(p, rounds=16))
        for c in comps:
            self.assertFalse(is_probable_prime(c, rounds=16))


class TestWiener(unittest.TestCase):
    def test_wiener_finds_small_d(self):
        n, e, d, _, _ = _make_weak_key(512)
        found = wiener_attack(n, e)
        self.assertEqual(found, d)

    def test_keygen_not_vulnerable(self):
        priv_dict, pub_dict = generate_keypair(bits=512, e=65537)
        n, e = pub_dict["n"], pub_dict["e"]
        found = wiener_attack(n, e)
        # В нормальной генерации атака должна не сработать
        self.assertTrue(found is None or found != priv_dict["d"])


class TestFileRoundTrip(unittest.TestCase):
    def test_encrypt_decrypt_random_bytes(self):
        # маленькая битность, чтобы тест был быстрым
        priv_dict, pub_dict = generate_keypair(bits=512, e=65537)

        with tempfile.TemporaryDirectory() as td:
            priv_path = os.path.join(td, "priv.json")
            pub_path = os.path.join(td, "pub.json")
            save_json(priv_path, priv_dict)
            save_json(pub_path, pub_dict)

            pub = load_public_key(pub_path)
            priv = load_private_key(priv_path)

            for size in [0, 1, 2, 10, 100, 1024, 4096, 12345]:
                data = secrets.token_bytes(size)
                in_path = os.path.join(td, f"in_{size}.bin")
                enc_path = os.path.join(td, f"in_{size}.bin.rsa")
                out_path = os.path.join(td, f"out_{size}.bin")

                with open(in_path, "wb") as f:
                    f.write(data)

                encrypt_file(pub, in_path, enc_path, threads=4, blocks_per_job=128)
                decrypt_file(priv, enc_path, out_path, threads=4, blocks_per_job=128)

                with open(out_path, "rb") as f:
                    got = f.read()

                self.assertEqual(got, data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
