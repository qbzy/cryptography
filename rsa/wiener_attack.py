# wiener_attack.py
"""
Атака Винера на RSA (Wiener's attack) для случая малого d.

Идея:
- строим цепную дробь e/n
- перебираем конвергенты k/d
- проверяем кандидатов на phi и восстановление p,q

Функция:
- wiener_attack(n, e) -> d или None
"""

from __future__ import annotations

import math
from typing import Iterable, List, Optional, Tuple


def _continued_fraction(num: int, den: int) -> List[int]:
    """Возвращает коэффициенты цепной дроби для num/den."""
    a = []
    while den:
        q = num // den
        a.append(q)
        num, den = den, num - q * den
    return a


def _convergents(cf: List[int]) -> Iterable[Tuple[int, int]]:
    """
    Генератор конвергентов (p_i, q_i) цепной дроби.
    Здесь p/q ~ исходному отношению.
    """
    # p[-2]=0, p[-1]=1; q[-2]=1, q[-1]=0
    p0, p1 = 0, 1
    q0, q1 = 1, 0
    for a in cf:
        p2 = a * p1 + p0
        q2 = a * q1 + q0
        yield p2, q2
        p0, p1 = p1, p2
        q0, q1 = q1, q2


def _is_perfect_square(x: int) -> int:
    """Если x — полный квадрат, вернуть sqrt(x), иначе -1."""
    if x < 0:
        return -1
    r = math.isqrt(x)
    if r * r == x:
        return r
    return -1


def wiener_attack(n: int, e: int) -> Optional[int]:
    """
    Пытается восстановить d по (n,e), если d слишком мал.
    Возвращает d или None.
    """
    if n <= 0 or e <= 0:
        raise ValueError("n and e must be positive")

    cf = _continued_fraction(e, n)
    for k, d in _convergents(cf):
        if k == 0:
            continue

        # phi = (e*d - 1)/k должно быть целым
        ed_minus_1 = e * d - 1
        if ed_minus_1 % k != 0:
            continue
        phi = ed_minus_1 // k

        # Для RSA: phi = (p-1)(q-1) = n - (p+q) + 1 => s = p+q = n - phi + 1
        s = n - phi + 1
        discr = s * s - 4 * n
        sqrt_discr = _is_perfect_square(discr)
        if sqrt_discr == -1:
            continue

        # p,q = (s ± sqrt(discr))/2
        if (s + sqrt_discr) % 2 != 0:
            continue
        p = (s + sqrt_discr) // 2
        q = (s - sqrt_discr) // 2
        if p <= 0 or q <= 0:
            continue
        if p * q != n:
            continue

        # успех
        return d

    return None
