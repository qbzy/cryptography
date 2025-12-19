# wiener_attack.py
"""
Требование 4:
Сервис атаки Винера должен возвращать:
- найденное d
- phi(n)
- коллекцию конвергентов (подходящих дробей) для e/n

Без math.isqrt: используем NumberTheoryService.is_perfect_square().
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

from rsa_math import NumberTheoryService


@dataclass(frozen=True)
class WienerAttackResult:
    d: int
    phi: int
    convergents: List[Tuple[int, int]]  # (k, d) для e/n


class WienerAttackService:
    @staticmethod
    def _continued_fraction(num: int, den: int) -> List[int]:
        a: List[int] = []
        while den != 0:
            q = num // den
            a.append(q)
            num, den = den, num - q * den
        return a

    @staticmethod
    def _convergents(cf: List[int]) -> List[Tuple[int, int]]:
        # p[-2]=0, p[-1]=1; q[-2]=1, q[-1]=0
        p0, p1 = 0, 1
        q0, q1 = 1, 0
        out: List[Tuple[int, int]] = []
        for a in cf:
            p2 = a * p1 + p0
            q2 = a * q1 + q0
            out.append((p2, q2))
            p0, p1 = p1, p2
            q0, q1 = q1, q2
        return out

    @staticmethod
    def attack(n: int, e: int) -> Optional[WienerAttackResult]:
        if n <= 0 or e <= 0:
            raise ValueError("n and e must be positive")

        cf = WienerAttackService._continued_fraction(e, n)
        conv = WienerAttackService._convergents(cf)

        for k, d in conv:
            if k == 0:
                continue
            ed_minus_1 = e * d - 1
            if ed_minus_1 % k != 0:
                continue
            phi = ed_minus_1 // k

            # phi = (p-1)(q-1) = n - (p+q) + 1 => s = p+q = n - phi + 1
            s = n - phi + 1
            discr = s * s - 4 * n
            sqrt_discr = NumberTheoryService.is_perfect_square(discr)
            if sqrt_discr == -1:
                continue

            if (s + sqrt_discr) % 2 != 0:
                continue
            p = (s + sqrt_discr) // 2
            q = (s - sqrt_discr) // 2
            if p <= 0 or q <= 0:
                continue
            if p * q != n:
                continue

            return WienerAttackResult(d=d, phi=phi, convergents=conv)

        return None
