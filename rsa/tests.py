# tests.py
from __future__ import annotations

import unittest
import secrets
import math

from rsa_math import NumberTheoryService, FermatTest, SolovayStrassenTest, MillerRabinTest
from rsa_core import RSAService
from wiener_attack import WienerAttackService


class TestNumberTheoryService(unittest.TestCase):
    def test_gcd_matches_math(self):
        for _ in range(200):
            a = secrets.randbelow(10_000) - 5_000
            b = secrets.randbelow(10_000) - 5_000
            self.assertEqual(NumberTheoryService.gcd(a, b), math.gcd(a, b))

    def test_egcd_bezout(self):
        for _ in range(200):
            a = secrets.randbelow(10_000) + 1
            b = secrets.randbelow(10_000) + 1
            g, x, y = NumberTheoryService.egcd(a, b)
            self.assertEqual(g, math.gcd(a, b))
            self.assertEqual(a * x + b * y, g)

    def test_pow_mod_matches_builtin(self):
        for _ in range(200):
            mod = secrets.randbelow(10_000) + 3
            base = secrets.randbelow(100_000)
            exp = secrets.randbelow(2000)
            self.assertEqual(NumberTheoryService.pow_mod(base, exp, mod), pow(base, exp, mod))

    def test_legendre_basic(self):
        # p=7: квадраты mod 7 -> {1,2,4}
        p = 7
        self.assertEqual(NumberTheoryService.legendre(1, p), 1)
        self.assertEqual(NumberTheoryService.legendre(2, p), 1)
        self.assertEqual(NumberTheoryService.legendre(3, p), -1)
        self.assertEqual(NumberTheoryService.legendre(0, p), 0)

    def test_jacobi_basic(self):
        # (a/n) для n простого совпадает с Лежандром
        n = 11
        for a in range(0, 11):
            j = NumberTheoryService.jacobi(a, n)
            l = NumberTheoryService.legendre(a, n) if a != 0 else 0
            self.assertEqual(j, l)


class TestPrimalityTests(unittest.TestCase):
    def test_all_tests_on_small(self):
        primes = [101, 103, 107, 109, 113, 127, 131]
        comps = [91, 93, 95, 99, 111, 119, 121]

        tests = [FermatTest(), SolovayStrassenTest(), MillerRabinTest()]
        for t in tests:
            for p in primes:
                self.assertTrue(t.is_probable_prime(p, 0.999))
            for c in comps:
                self.assertFalse(t.is_probable_prime(c, 0.999))


class TestRSAAndWiener(unittest.TestCase):
    def test_rsa_encrypt_decrypt_int(self):
        svc = RSAService(RSAService.PrimeTestType.MILLER_RABIN, min_prob=0.999, bits=512, e=65537)
        priv, pub = svc.generate_keypair()

        m = 123456789
        c = RSAService.encrypt_int(m, pub)
        m2 = RSAService.decrypt_int(c, priv)
        self.assertEqual(m2, m)

    def test_wiener_result_fields(self):
        # искусственно слабый ключ: маленький d
        # генерируем p,q и конструируем e = d^{-1} mod phi
        while True:
            svc = RSAService(RSAService.PrimeTestType.MILLER_RABIN, min_prob=0.999, bits=256, e=65537)
            # возьмём только p,q из keygen (так проще для теста)
            priv, pub = svc.generate_keypair()
            p, q = priv.p, priv.q
            n = p * q
            phi = (p - 1) * (q - 1)

            d = (1 << 32) + 1  # маленький d
            if NumberTheoryService.gcd(d, phi) != 1:
                continue
            e = NumberTheoryService.modinv(d, phi)
            res = WienerAttackService.attack(n, e)
            if res is not None:
                self.assertEqual(res.d, d)
                self.assertIsInstance(res.phi, int)
                self.assertTrue(len(res.convergents) > 0)
                break


if __name__ == "__main__":
    unittest.main(verbosity=2)
