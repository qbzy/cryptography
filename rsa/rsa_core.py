# rsa_core.py
"""
Ядро RSA:
- RSAPublicKey / RSAPrivateKey
- шифрование/дешифрование int
- блочное кодирование bytes <-> int для file-формата (fixed-size ciphertext blocks)

Важно:
Это "raw RSA" (без OAEP/PKCS#1 padding).
Для реальной безопасности так делать нельзя.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from rsa_math import gcd, modinv, pow_mod


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int

    @property
    def k(self) -> int:
        """Длина модуля n в байтах."""
        return (self.n.bit_length() + 7) // 8

    @property
    def max_plain_block(self) -> int:
        """
        Максимум байт полезной нагрузки в одном RSA-блоке plaintext.
        Мы кодируем как: [len:1][data:<=k-2][pad zeros...] => всего k-1 байт.
        """
        if self.k < 3:
            raise ValueError("Modulus too small for this block format (need k>=3)")
        return self.k - 2


@dataclass(frozen=True)
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: Optional[int] = None
    q: Optional[int] = None
    dp: Optional[int] = None
    dq: Optional[int] = None
    qinv: Optional[int] = None

    @property
    def k(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @property
    def max_plain_block(self) -> int:
        if self.k < 3:
            raise ValueError("Modulus too small for this block format (need k>=3)")
        return self.k - 2


def encrypt_int(m: int, pub: RSAPublicKey) -> int:
    """RSA encryption: c = m^e mod n."""
    if not (0 <= m < pub.n):
        raise ValueError("Message representative out of range")
    return pow_mod(m, pub.e, pub.n)


def decrypt_int(c: int, priv: RSAPrivateKey) -> int:
    """RSA decryption: m = c^d mod n (with CRT optimization if parameters exist)."""
    if not (0 <= c < priv.n):
        raise ValueError("Ciphertext representative out of range")

    # CRT ускорение (если есть параметры)
    if priv.p and priv.q and priv.dp and priv.dq and priv.qinv:
        p, q = priv.p, priv.q
        dp, dq, qinv = priv.dp, priv.dq, priv.qinv

        m1 = pow_mod(c % p, dp, p)
        m2 = pow_mod(c % q, dq, q)
        h = (qinv * (m1 - m2)) % p
        m = (m2 + h * q) % (p * q)
        return m

    return pow_mod(c, priv.d, priv.n)


def encode_plain_block(data: bytes, pub: RSAPublicKey) -> int:
    """
    Кодирует байты в integer < n для RSA.
    Формат внутри: (k-1 байт)
        b0 = len(data) (1 байт)
        b1..bL = data
        остальное = нули
    """
    max_len = pub.max_plain_block
    if len(data) > max_len:
        raise ValueError(f"Plain block too large: {len(data)} > {max_len}")
    k = pub.k
    payload = bytes([len(data)]) + data
    payload = payload.ljust(k - 1, b"\x00")
    m = int.from_bytes(payload, "big")
    # m гарантированно < 256^(k-1) <= n (для k байт модуля) — проверка не обязательна
    return m


def decode_plain_block(m: int, priv: RSAPrivateKey) -> bytes:
    """Декодирует integer plaintext (после RSA) обратно в исходные байты блока."""
    k = priv.k
    raw = m.to_bytes(k - 1, "big")
    L = raw[0]
    if L > priv.max_plain_block:
        raise ValueError("Invalid plaintext block length prefix")
    return raw[1:1 + L]


def encrypt_block(data: bytes, pub: RSAPublicKey) -> bytes:
    """Шифрует один plaintext-блок (<= max_plain_block) в ciphertext длиной ровно k байт."""
    m = encode_plain_block(data, pub)
    c = encrypt_int(m, pub)
    return c.to_bytes(pub.k, "big")


def decrypt_block(block: bytes, priv: RSAPrivateKey) -> bytes:
    """Дешифрует один ciphertext-блок длиной k байт в plaintext байты."""
    if len(block) != priv.k:
        raise ValueError("Ciphertext block has wrong length")
    c = int.from_bytes(block, "big")
    m = decrypt_int(c, priv)
    return decode_plain_block(m, priv)


def validate_public_params(n: int, e: int) -> None:
    if n <= 0 or e <= 1:
        raise ValueError("Invalid RSA public parameters")
    if e % 2 == 0:
        raise ValueError("Public exponent e must be odd")


def validate_private_params(n: int, e: int, d: int) -> None:
    validate_public_params(n, e)
    if d <= 1:
        raise ValueError("Invalid private exponent d")
