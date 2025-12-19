# rsa_math.py
"""
Математические примитивы для RSA (stdlib-only).

Содержит:
- gcd, egcd, modinv
- pow_mod (обертка над встроенным pow(a, e, m))
- Miller–Rabin probable prime test
- generate_prime(bits)

Примечание по Miller–Rabin:
Вероятность ложноположительного результата для составного n
не превышает (1/4)^t при случайных основаниях, где t — число раундов.
Мы выбираем t по битности с запасом.
"""

from __future__ import annotations

import secrets
import math
from typing import Tuple


# Небольшой список простых для предварительного деления (ускоряет MR)
_SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29,
    31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
    127, 131, 137, 139, 149, 151, 157, 163, 167, 173,
    179, 181, 191, 193, 197, 199, 211, 223, 227, 229,
    233, 239, 241, 251, 257, 263, 269, 271, 277, 281,
    283, 293, 307, 311, 313, 317, 331, 337, 347, 349,
]


def gcd(a: int, b: int) -> int:
    """Наибольший общий делитель."""
    return math.gcd(a, b)


def egcd(a: int, b: int) -> Tuple[int, int, int]:
    """
    Расширенный алгоритм Евклида.
    Возвращает (g, x, y): a*x + b*y = g = gcd(a,b)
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


def modinv(a: int, m: int) -> int:
    """Обратный по модулю: a^{-1} mod m."""
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("modinv does not exist (a and modulus are not coprime)")
    return x % m


def pow_mod(base: int, exp: int, mod: int) -> int:
    """Быстрое возведение в степень по модулю."""
    return pow(base, exp, mod)


def _mr_rounds(bits: int) -> int:
    """
    Выбор числа раундов Миллера–Рабина с запасом.
    Для учебного проекта берём консервативно.

    Примерная оценка ложноположительного <= 4^-t.
    t=32 => ~2^-64, t=48 => ~2^-96, t=64 => ~2^-128.
    """
    if bits >= 2048:
        return 64
    if bits >= 1024:
        return 64
    if bits >= 512:
        return 48
    return 32


def is_probable_prime(n: int, rounds: int | None = None) -> bool:
    """
    Тест Миллера–Рабина (вероятностный).
    Возвращает True, если n вероятно простое.
    """
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Представим n-1 = d * 2^s, d нечётное
    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2

    if rounds is None:
        rounds = _mr_rounds(n.bit_length())

    # Свидетели выбираем крипто-случайно
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # [2, n-2]
        x = pow_mod(a, d, n)
        if x == 1 or x == n - 1:
            continue
        composite = True
        for __ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                composite = False
                break
        if composite:
            return False
    return True


def generate_prime(bits: int) -> int:
    """
    Генерирует вероятно простое число заданной битности.
    Устанавливаем старший бит и делаем число нечётным.
    """
    if bits < 2:
        raise ValueError("bits must be >= 2")

    while True:
        # Ставим старший бит, чтобы гарантировать битность
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate
