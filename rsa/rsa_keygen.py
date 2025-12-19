# rsa_keygen.py
"""
Генерация ключей RSA + защита от атаки Винера.

Требования:
- p,q — большие простые заданной битности
- e обычно 65537
- d = e^{-1} mod phi
- Защита:
  1) строгий критерий "d не слишком мал"
  2) самопроверка wiener_attack(n,e); если находит d — регенерируем
"""

from __future__ import annotations

import json
import math
from dataclasses import asdict
from typing import Dict, Tuple

from rsa_math import gcd, modinv, generate_prime
from rsa_core import RSAPublicKey, RSAPrivateKey, validate_public_params
from wiener_attack import wiener_attack


def _wiener_min_d_threshold(n: int) -> int:
    """
    Строгий порог для защиты от Wiener:

    Классическое условие уязвимости (упрощённо):
        d < (1/3) * n^(1/4)
    Мы применяем более строгую/безопасную эвристику:
        d >= 2^(bitlen(n)/4 + 16)

    Это "запас" к n^(1/4), чтобы исключать слишком маленький d.
    """
    bits = n.bit_length()
    return 1 << (bits // 4 + 16)


def generate_keypair(bits: int, e: int = 65537) -> Tuple[Dict, Dict]:
    """
    Генерирует (private_dict, public_dict) для JSON.

    private: n,e,d,p,q,dp,dq,qinv,bits
    public: n,e,bits
    """
    if bits < 512:
        raise ValueError("bits should be >= 512 for a meaningful RSA demo")
    if e <= 2 or e % 2 == 0:
        raise ValueError("e must be an odd integer > 2 (typically 65537)")

    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits - bits // 2)
        if p == q:
            continue

        n = p * q
        if n.bit_length() != bits:
            # иногда может получиться на 1 бит меньше
            continue

        phi = (p - 1) * (q - 1)
        if gcd(e, phi) != 1:
            continue

        d = modinv(e, phi)

        # Защита #1: d не слишком мал
        if d < _wiener_min_d_threshold(n):
            continue

        # Защита #2: прямой прогон Wiener
        found = wiener_attack(n, e)
        if found == d:
            continue

        # CRT параметры
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = modinv(q, p)

        priv = RSAPrivateKey(n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv)
        pub = RSAPublicKey(n=n, e=e)

        private_dict = {
            "bits": bits,
            "n": priv.n,
            "e": priv.e,
            "d": priv.d,
            "p": priv.p,
            "q": priv.q,
            "dp": priv.dp,
            "dq": priv.dq,
            "qinv": priv.qinv,
        }
        public_dict = {
            "bits": bits,
            "n": pub.n,
            "e": pub.e,
        }
        return private_dict, public_dict


def save_json(path: str, obj: Dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True)


def load_json(path: str) -> Dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_public_key(path: str) -> RSAPublicKey:
    d = load_json(path)
    n = int(d["n"])
    e = int(d["e"])
    validate_public_params(n, e)
    return RSAPublicKey(n=n, e=e)


def load_private_key(path: str) -> RSAPrivateKey:
    d = load_json(path)
    n = int(d["n"])
    e = int(d["e"])
    priv = RSAPrivateKey(
        n=n,
        e=e,
        d=int(d["d"]),
        p=int(d.get("p")) if d.get("p") is not None else None,
        q=int(d.get("q")) if d.get("q") is not None else None,
        dp=int(d.get("dp")) if d.get("dp") is not None else None,
        dq=int(d.get("dq")) if d.get("dq") is not None else None,
        qinv=int(d.get("qinv")) if d.get("qinv") is not None else None,
    )
    return priv
