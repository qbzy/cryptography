# rsa_math.py
"""
Требования:
1) Stateless-сервис (NumberTheoryService) для:
   - gcd (Евклид вручную)
   - egcd (расширенный Евклид + Безу)
   - pow_mod (без pow(a,e,m))
   - legendre, jacobi
2) OO интерфейс вероятностного теста простоты + Template Method:
   - Fermat, Solovay–Strassen, Miller–Rabin
   - метод: is_probable_prime(n, min_prob in [0.5, 1))

Запрещено в основной реализации:
- math.gcd
- pow(a, e, m)
- math.isqrt
"""

from __future__ import annotations

import secrets
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional, List


class NumberTheoryService:
    """Stateless компонентный сервис теории чисел (всё вручную)."""

    @staticmethod
    def gcd(a: int, b: int) -> int:
        """НОД по Евклиду (ручная реализация)."""
        a, b = abs(a), abs(b)
        while b != 0:
            a, b = b, a % b
        return a

    @staticmethod
    def egcd(a: int, b: int) -> tuple[int, int, int]:
        """
        Расширенный Евклид:
        возвращает (g, x, y): a*x + b*y = g = gcd(a,b)
        """
        old_r, r = a, b
        old_x, x = 1, 0
        old_y, y = 0, 1
        while r != 0:
            q = old_r // r
            old_r, r = r, old_r - q * r
            old_x, x = x, old_x - q * x
            old_y, y = y, old_y - q * y
        return old_r, old_x, old_y

    @staticmethod
    def modinv(a: int, m: int) -> int:
        """Обратный по модулю через egcd."""
        g, x, _ = NumberTheoryService.egcd(a, m)
        if g != 1 and g != -1:
            raise ValueError("modinv does not exist (not coprime)")
        return x % m

    @staticmethod
    def pow_mod(base: int, exp: int, mod: int) -> int:
        """
        Возведение в степень по модулю (square-and-multiply).
        Запрещено использовать pow(base, exp, mod).
        """
        if mod <= 0:
            raise ValueError("mod must be positive")
        if exp < 0:
            raise ValueError("negative exponent not supported in pow_mod")
        base %= mod
        result = 1 % mod
        e = exp
        b = base
        while e > 0:
            if e & 1:
                result = (result * b) % mod
            b = (b * b) % mod
            e >>= 1
        return result

    @staticmethod
    def isqrt(n: int) -> int:
        """
        Целочисленный sqrt (Newton), без math.isqrt.
        """
        if n < 0:
            raise ValueError("isqrt() argument must be nonnegative")
        if n < 2:
            return n
        # начальное приближение: 2^ceil(bitlen/2)
        x = 1 << ((n.bit_length() + 1) // 2)
        while True:
            y = (x + n // x) // 2
            if y >= x:
                return x
            x = y

    @staticmethod
    def is_perfect_square(n: int) -> int:
        """Возвращает sqrt(n) если n полный квадрат, иначе -1."""
        if n < 0:
            return -1
        r = NumberTheoryService.isqrt(n)
        return r if r * r == n else -1

    @staticmethod
    def legendre(a: int, p: int) -> int:
        """
        Символ Лежандра (a/p), где p — нечётное простое.
        Возвращает -1, 0, 1.
        """
        if p <= 2 or p % 2 == 0:
            raise ValueError("p must be an odd prime for Legendre symbol")
        a %= p
        if a == 0:
            return 0
        # a^((p-1)/2) ≡  1 (mod p) если квадрат, ≡ -1 если неквадрат.
        t = NumberTheoryService.pow_mod(a, (p - 1) // 2, p)
        if t == 1:
            return 1
        if t == p - 1:
            return -1
        # для простого p других значений быть не должно
        return 0

    @staticmethod
    def jacobi(a: int, n: int) -> int:
        """
        Символ Якоби (a/n), n нечётное положительное.
        Возвращает -1, 0, 1.
        """
        if n <= 0 or n % 2 == 0:
            raise ValueError("n must be positive odd for Jacobi symbol")
        a %= n
        if a == 0:
            return 0
        result = 1
        while a != 0:
            # вынесем фактор 2^t из a
            while (a & 1) == 0:
                a >>= 1
                r = n & 7  # n mod 8
                if r == 3 or r == 5:
                    result = -result
            # квадратичная взаимность
            a, n = n, a
            if (a & 3) == 3 and (n & 3) == 3:
                result = -result
            a %= n
        return result if n == 1 else 0


_SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29,
    31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
]


class ProbabilisticPrimalityTest(ABC):
    """
    Интерфейс + Template Method для вероятностных тестов простоты.

    Контракт: is_probable_prime(n, min_prob) где min_prob ∈ [0.5, 1).

    Template Method:
      - базовые проверки
      - rounds = compute_rounds(min_prob)
      - for rounds: choose base a -> iteration(n, a)
    """

    per_round_false_positive: float  # верхняя граница вероятности "ложно-простое" за 1 итерацию

    def is_probable_prime(self, n: int, min_prob: float) -> bool:
        if not (0.5 <= min_prob < 1.0):
            raise ValueError("min_prob must be in [0.5, 1)")
        if n < 2:
            return False
        for p in _SMALL_PRIMES:
            if n == p:
                return True
            if n % p == 0:
                return False
        if (n & 1) == 0:
            return False

        rounds = self._rounds_for_min_prob(min_prob)

        for _ in range(rounds):
            a = self._choose_base(n)
            if not self._iteration(n, a):
                return False
        return True

    def _rounds_for_min_prob(self, min_prob: float) -> int:
        """
        Подбираем число итераций из min_prob и оценки per_round_false_positive.
        Идём итеративно (без math.log / степеней).
        """
        # хотим: 1 - (fp^t) >= min_prob  => fp^t <= 1-min_prob
        target = 1.0 - min_prob
        fp = float(self.per_round_false_positive)

        # на всякий случай
        if fp <= 0.0:
            return 1
        if target <= 0.0:
            # очень близко к 1 — дадим разумный верхний предел
            return 128

        t = 0
        p = 1.0
        while p > target:
            t += 1
            p *= fp
            if t >= 512:
                # защитный предел, чтобы не зависнуть
                break
        return max(1, t)

    def _choose_base(self, n: int) -> int:
        """Случайное основание a из [2, n-2]."""
        return secrets.randbelow(n - 3) + 2

    @abstractmethod
    def _iteration(self, n: int, a: int) -> bool:
        """Одна итерация теста (шаг шаблонного метода)."""
        raise NotImplementedError


class FermatTest(ProbabilisticPrimalityTest):
    """
    Тест Ферма.
    Важно: для чисел Кармайкла тест может "всегда" говорить 'простое' (для многих a),
    поэтому per_round_false_positive=0.5 — лишь учебная оценка, не строгая гарантия.
    """

    per_round_false_positive = 0.5

    def _iteration(self, n: int, a: int) -> bool:
        if NumberTheoryService.gcd(a, n) != 1:
            return False
        return NumberTheoryService.pow_mod(a, n - 1, n) == 1


class SolovayStrassenTest(ProbabilisticPrimalityTest):
    """Тест Соловея–Штрассена. Для составного n ошибка <= 1/2 за итерацию."""

    per_round_false_positive = 0.5

    def _iteration(self, n: int, a: int) -> bool:
        g = NumberTheoryService.gcd(a, n)
        if g != 1:
            return False

        j = NumberTheoryService.jacobi(a, n)
        if j == 0:
            return False

        r = NumberTheoryService.pow_mod(a, (n - 1) // 2, n)
        j_mod = (n - 1) if j == -1 else 1
        return r == j_mod


class MillerRabinTest(ProbabilisticPrimalityTest):
    """Тест Миллера–Рабина. Ошибка <= 1/4 за итерацию для нечётного составного n."""

    per_round_false_positive = 0.25

    def _iteration(self, n: int, a: int) -> bool:
        g = NumberTheoryService.gcd(a, n)
        if g != 1:
            return False

        # n-1 = d * 2^s
        d = n - 1
        s = 0
        while (d & 1) == 0:
            d >>= 1
            s += 1

        x = NumberTheoryService.pow_mod(a, d, n)
        if x == 1 or x == n - 1:
            return True

        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                return True
        return False
