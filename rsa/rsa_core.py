# rsa_core.py
"""
Требование 3:
ООП-сервис RSA + nested KeyGen + nested enum выбора теста простоты.

Запрещено:
- pow(a,e,m)
- math.gcd

Защита от:
- атаки Ферма (p и q не должны быть слишком близки)
- атаки Винера (d не должен быть мал + самопроверка WienerAttackService)
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple

from rsa_math import (
    NumberTheoryService,
    FermatTest,
    SolovayStrassenTest,
    MillerRabinTest,
    ProbabilisticPrimalityTest,
)
from wiener_attack import WienerAttackService


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int


@dataclass(frozen=True)
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int


class RSAService:
    class PrimeTestType(Enum):
        FERMAT = "fermat"
        SOLOVAY_STRASSEN = "solovay_strassen"
        MILLER_RABIN = "miller_rabin"

    class KeyGen:
        def __init__(self, prime_test_type: "RSAService.PrimeTestType", min_prob: float, bits: int, e: int = 65537):
            if bits < 256:
                raise ValueError("bits must be >= 256 (use 2048 for real workloads)")
            if not (0.5 <= min_prob < 1.0):
                raise ValueError("min_prob must be in [0.5, 1)")
            if e <= 2 or (e & 1) == 0:
                raise ValueError("e must be odd integer > 2")

            self.prime_test_type = prime_test_type
            self.min_prob = min_prob
            self.bits = bits
            self.e = e
            self._test = self._make_test(prime_test_type)

        def _make_test(self, t: "RSAService.PrimeTestType") -> ProbabilisticPrimalityTest:
            if t == RSAService.PrimeTestType.FERMAT:
                return FermatTest()
            if t == RSAService.PrimeTestType.SOLOVAY_STRASSEN:
                return SolovayStrassenTest()
            if t == RSAService.PrimeTestType.MILLER_RABIN:
                return MillerRabinTest()
            raise ValueError("Unknown prime test type")

        def _random_odd_with_bits(self, bits: int) -> int:
            x = secrets.randbits(bits)
            x |= (1 << (bits - 1))  # старший бит
            x |= 1                  # нечётное
            return x

        def _generate_prime(self, bits: int) -> int:
            while True:
                cand = self._random_odd_with_bits(bits)
                if self._test.is_probable_prime(cand, self.min_prob):
                    return cand

        def _min_wiener_d_threshold(self, n_bits: int) -> int:
            """
            Классический Wiener-уязвимый диапазон ~ d < (1/3) * n^(1/4).
            Мы берём строгий запас: d >= 2^(n_bits/4 + 16).
            """
            return 1 << (n_bits // 4 + 16)

        def _min_fermat_diff_threshold(self, n_bits: int) -> int:
            """
            Ферма-факторизация быстра, когда p и q "слишком близки".
            Упрощённый практический фильтр:
              |p - q| >= 2^(n_bits/4)
            Это ставит p и q достаточно далеко, чтобы не попасть в "слабую" зону.
            """
            return 1 << (n_bits // 4)

        def generate_keypair(self) -> Tuple[RSAPrivateKey, RSAPublicKey]:
            half1 = self.bits // 2
            half2 = self.bits - half1

            while True:
                p = self._generate_prime(half1)
                q = self._generate_prime(half2)
                if p == q:
                    continue

                n = p * q
                if n.bit_length() != self.bits:
                    continue

                # защита от Fermat factoring: p и q не близки
                if abs(p - q) < self._min_fermat_diff_threshold(self.bits):
                    continue

                phi = (p - 1) * (q - 1)
                if NumberTheoryService.gcd(self.e, phi) != 1:
                    continue

                d = NumberTheoryService.modinv(self.e, phi)

                # защита от Wiener: d не маленький
                if d < self._min_wiener_d_threshold(self.bits):
                    continue

                # самопроверка Wiener
                wa = WienerAttackService.attack(n, self.e)
                if wa is not None and wa.d == d:
                    continue

                priv = RSAPrivateKey(n=n, e=self.e, d=d, p=p, q=q)
                pub = RSAPublicKey(n=n, e=self.e)
                return priv, pub

    def __init__(self, prime_test_type: "RSAService.PrimeTestType", min_prob: float, bits: int, e: int = 65537):
        # делегируем параметры во вложенный сервис KeyGen (как требует условие)
        self.keygen = RSAService.KeyGen(prime_test_type, min_prob, bits, e=e)

    @staticmethod
    def encrypt_int(m: int, pub: RSAPublicKey) -> int:
        if not (0 <= m < pub.n):
            raise ValueError("message representative out of range")
        return NumberTheoryService.pow_mod(m, pub.e, pub.n)

    @staticmethod
    def decrypt_int(c: int, priv: RSAPrivateKey) -> int:
        if not (0 <= c < priv.n):
            raise ValueError("ciphertext representative out of range")
        return NumberTheoryService.pow_mod(c, priv.d, priv.n)

    def generate_keypair(self) -> Tuple[RSAPrivateKey, RSAPublicKey]:
        return self.keygen.generate_keypair()
