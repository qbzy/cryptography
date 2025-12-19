# -*- coding: utf-8 -*-
"""
symcrypto.py — референсная (учебная) реализация DES, TripleDES (TDEA/3DES) и DEAL
с поддержкой режимов шифрования, паддингов и шифрования/дешифрования файлов.

⚠️ ВАЖНО (безопасность/современность):
- DES и 3DES считаются устаревшими для защиты новой информации.
- Код предназначен для учебных целей, совместимости с легаси-данными и демонстрации
  стандартных конструкций (Feistel, режимы работы блочных шифров и т.п.).
- Для реальных проектов используйте современные примитивы (например, AES-GCM),
  проверенные библиотеки и аутентифицированное шифрование.

Особенности реализации (по ТЗ):
- Без сторонних криптобиблиотек (pycryptodome и т.п.) — всё вручную:
  ключевое расписание, S-блоки, перестановки, раунды.
- Разрешено: secrets (CSPRNG), hashlib/hmac (хэши).
- Режимы: ECB, CBC, PCBC, CFB (CFB-64/CFB-128, т.е. полный блок), OFB (полный блок),
  CTR, Random Delta (кастомный режим на основе CTR с псевдослучайным приращением).
- Паддинги: Zeros, ANSI X9.23, PKCS7, ISO 10126 (случайные байты).
- Асинхронная работа с файлами: asyncio + aiofiles (aiofiles — опциональная зависимость).
- Многопоточность: ThreadPoolExecutor для независимых блоков (ECB/CTR).

Совместимость/спецификации:
- DES: FIPS PUB 46-3 (перестановки, S-box, key schedule).
- TDEA/3DES: NIST SP 800-67 / ANSI X9.52 (EDE конфигурация, keying option 1/2).
- DEAL: описание (Knudsen) и детальная схема раундов/ключевого расписания приведена, например,
  в работе Kelsey & Schneier “Key-Schedule Cryptanalysis of DEAL” (SAC'99);
  в коде реализована схема раундов/раунд-ключей согласно формулировкам из этой публикации.

Файловый формат (встроенный заголовок):
- Для удобства CLI/файловых функций мы пишем небольшой заголовок:
  MAGIC(8) + version + algo_id + mode_id + pad_id + block_size + iv_len + orig_len(8) + IV
  Это НЕ стандартный контейнер. Он нужен, чтобы при расшифровке не требовать
  отдельной передачи IV/режима/паддинга и корректно восстановить длину (особенно для Zeros).

Основные интерфейсы:
- DES / TripleDES / DEAL: блочные шифры (encrypt_block/decrypt_block).
- Cipher: выбор алгоритма/режима/паддинга и шифрование bytes.
- encrypt_file_sync / decrypt_file_sync: синхронное шифрование файлов.
- encrypt_file_async / decrypt_file_async: асинхронное (aiofiles).
- CLI: python -m symcrypto encrypt|decrypt ...

"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Literal, List, Tuple, Dict, Iterable, Union
import os
import secrets
import hashlib
import hmac
import asyncio
import struct
from concurrent.futures import ThreadPoolExecutor

try:
    import aiofiles  # type: ignore
except Exception:  # pragma: no cover
    aiofiles = None


# =============================================================================
# Utils
# =============================================================================

def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def _int_from_bytes(b: bytes) -> int:
    return int.from_bytes(b, "big", signed=False)

def _int_to_bytes(x: int, nbytes: int) -> bytes:
    return x.to_bytes(nbytes, "big", signed=False)

def _left_rotate(v: int, shift: int, width: int) -> int:
    shift %= width
    mask = (1 << width) - 1
    return ((v << shift) & mask) | (v >> (width - shift))

def _chunks_exact(data: bytes, block_size: int) -> List[bytes]:
    if len(data) % block_size != 0:
        raise ValueError("Data length must be multiple of block_size")
    return [data[i:i+block_size] for i in range(0, len(data), block_size)]

def _require_bytes(b: Optional[bytes], n: int, what: str) -> bytes:
    if b is None:
        raise ValueError(f"{what} is required")
    if len(b) != n:
        raise ValueError(f"{what} length must be {n} bytes")
    return b


# =============================================================================
# Padding
# =============================================================================

class PaddingError(ValueError):
    pass

class Padding:
    name: str = "base"
    def pad(self, data: bytes, block_size: int) -> bytes:
        raise NotImplementedError
    def unpad(self, data: bytes, block_size: int) -> bytes:
        raise NotImplementedError

class ZerosPadding(Padding):
    """
    Zeros padding. НЕоднозначно обратим, если исходные данные могут оканчиваться 0x00.
    В файловом API мы дополнительно сохраняем исходную длину, чтобы восстановление было точным.
    """
    name = "zeros"

    def pad(self, data: bytes, block_size: int) -> bytes:
        if block_size <= 0:
            raise ValueError("block_size must be > 0")
        rem = len(data) % block_size
        pad_len = 0 if rem == 0 else (block_size - rem)
        return data + b"\x00" * pad_len

    def unpad(self, data: bytes, block_size: int) -> bytes:
        # Снимаем *все* хвостовые нули. Может удалить "реальные" нули.
        return data.rstrip(b"\x00")

class AnsiX923Padding(Padding):
    """
    ANSI X9.23 / ANSI X.923: добивка нулями, последний байт = длина добивки.
    """
    name = "ansix923"

    def pad(self, data: bytes, block_size: int) -> bytes:
        rem = len(data) % block_size
        pad_len = block_size - rem if rem != 0 else block_size
        return data + (b"\x00" * (pad_len - 1)) + bytes([pad_len])

    def unpad(self, data: bytes, block_size: int) -> bytes:
        if not data or len(data) % block_size != 0:
            raise PaddingError("Invalid padded length")
        pad_len = data[-1]
        if pad_len < 1 or pad_len > block_size:
            raise PaddingError("Invalid ANSI X9.23 pad length")
        if any(b != 0 for b in data[-pad_len:-1]):
            raise PaddingError("Invalid ANSI X9.23 padding bytes")
        return data[:-pad_len]

class PKCS7Padding(Padding):
    """
    PKCS#7: N байт со значением N, где N в [1..block_size]; всегда добавляется хотя бы 1 блок.
    """
    name = "pkcs7"

    def pad(self, data: bytes, block_size: int) -> bytes:
        rem = len(data) % block_size
        pad_len = block_size - rem if rem != 0 else block_size
        return data + bytes([pad_len]) * pad_len

    def unpad(self, data: bytes, block_size: int) -> bytes:
        if not data or len(data) % block_size != 0:
            raise PaddingError("Invalid padded length")
        pad_len = data[-1]
        if pad_len < 1 or pad_len > block_size:
            raise PaddingError("Invalid PKCS7 pad length")
        if data[-pad_len:] != bytes([pad_len]) * pad_len:
            raise PaddingError("Invalid PKCS7 padding bytes")
        return data[:-pad_len]

class ISO10126Padding(Padding):
    """
    ISO 10126: случайные байты, последний байт = длина добивки.
    """
    name = "iso10126"

    def pad(self, data: bytes, block_size: int) -> bytes:
        rem = len(data) % block_size
        pad_len = block_size - rem if rem != 0 else block_size
        if pad_len == 1:
            return data + bytes([1])
        return data + secrets.token_bytes(pad_len - 1) + bytes([pad_len])

    def unpad(self, data: bytes, block_size: int) -> bytes:
        if not data or len(data) % block_size != 0:
            raise PaddingError("Invalid padded length")
        pad_len = data[-1]
        if pad_len < 1 or pad_len > block_size:
            raise PaddingError("Invalid ISO10126 pad length")
        return data[:-pad_len]

PADDING_MAP: Dict[str, Padding] = {
    "zeros": ZerosPadding(),
    "ansix923": AnsiX923Padding(),
    "pkcs7": PKCS7Padding(),
    "iso10126": ISO10126Padding(),
}


# =============================================================================
# Block cipher abstraction
# =============================================================================

class BlockCipher:
    block_size: int  # in bytes

    def encrypt_block(self, block: bytes) -> bytes:
        raise NotImplementedError

    def decrypt_block(self, block: bytes) -> bytes:
        raise NotImplementedError


# =============================================================================
# DES (FIPS 46-3) — tables
# =============================================================================

_IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

_FP = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
]

_E = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]

_P = [
    16, 7, 20, 21,
    29, 12, 28, 17,
    1, 15, 23, 26,
    5, 18, 31, 10,
    2, 8, 24, 14,
    32, 27, 3, 9,
    19, 13, 30, 6,
    22, 11, 4, 25,
]

_PC1 = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
]

_PC2 = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

_SBOX = [
    # S1
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    # S2
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    # S3
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    # S4
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    # S5
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    # S6
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    # S7
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    # S8
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]

def _permute(x: int, table: List[int], in_bits: int) -> int:
    """Generic bit permutation; table is 1-indexed from MSB (FIPS-style)."""
    out = 0
    for p in table:
        bit = (x >> (in_bits - p)) & 1
        out = (out << 1) | bit
    return out

def _des_f(r32: int, k48: int) -> int:
    e48 = _permute(r32, _E, 32)
    x48 = e48 ^ k48
    out32 = 0
    for i in range(8):
        shift = (7 - i) * 6
        chunk = (x48 >> shift) & 0x3F
        row = ((chunk >> 5) << 1) | (chunk & 0x01)
        col = (chunk >> 1) & 0x0F
        s = _SBOX[i][row][col]
        out32 = (out32 << 4) | s
    return _permute(out32, _P, 32)

def _des_key_schedule(key64: bytes) -> List[int]:
    if len(key64) != 8:
        raise ValueError("DES key must be 8 bytes")
    k = _int_from_bytes(key64)
    k56 = _permute(k, _PC1, 64)
    c = (k56 >> 28) & ((1 << 28) - 1)
    d = k56 & ((1 << 28) - 1)
    subkeys: List[int] = []
    for shift in _SHIFTS:
        c = _left_rotate(c, shift, 28)
        d = _left_rotate(d, shift, 28)
        cd = (c << 28) | d
        k48 = _permute(cd, _PC2, 56)
        subkeys.append(k48)
    return subkeys

class DES(BlockCipher):
    """DES block cipher (64-bit block) as per FIPS 46-3."""
    block_size = 8

    def __init__(self, key: bytes):
        if len(key) != 8:
            raise ValueError("DES key must be exactly 8 bytes")
        self.key = key
        self._subkeys = _des_key_schedule(key)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("DES block must be 8 bytes")
        x = _int_from_bytes(block)
        x = _permute(x, _IP, 64)
        l = (x >> 32) & 0xFFFFFFFF
        r = x & 0xFFFFFFFF
        for k in self._subkeys:
            l, r = r, (l ^ _des_f(r, k)) & 0xFFFFFFFF
        pre = (r << 32) | l
        out = _permute(pre, _FP, 64)
        return _int_to_bytes(out, 8)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("DES block must be 8 bytes")
        x = _int_from_bytes(block)
        x = _permute(x, _IP, 64)
        l = (x >> 32) & 0xFFFFFFFF
        r = x & 0xFFFFFFFF
        for k in reversed(self._subkeys):
            l, r = r, (l ^ _des_f(r, k)) & 0xFFFFFFFF
        pre = (r << 32) | l
        out = _permute(pre, _FP, 64)
        return _int_to_bytes(out, 8)

class TripleDES(BlockCipher):
    """
    Triple DES (TDEA) in EDE configuration:
    - 2-key: 16 bytes => K1, K2, K3=K1
    - 3-key: 24 bytes => K1, K2, K3
    """
    block_size = 8

    def __init__(self, key: bytes):
        if len(key) not in (16, 24):
            raise ValueError("TripleDES key must be 16 or 24 bytes")
        if len(key) == 16:
            k1, k2, k3 = key[:8], key[8:], key[:8]
        else:
            k1, k2, k3 = key[:8], key[8:16], key[16:24]
        self._d1 = DES(k1)
        self._d2 = DES(k2)
        self._d3 = DES(k3)

    def encrypt_block(self, block: bytes) -> bytes:
        b = self._d1.encrypt_block(block)
        b = self._d2.decrypt_block(b)
        b = self._d3.encrypt_block(b)
        return b

    def decrypt_block(self, block: bytes) -> bytes:
        b = self._d3.decrypt_block(block)
        b = self._d2.encrypt_block(b)
        b = self._d1.decrypt_block(b)
        return b


# =============================================================================
# DEAL (Knudsen / Outerbridge): 128-bit block cipher with DES round function
# =============================================================================

_DEAL_RSTAR = bytes.fromhex("0123456789ABCDEF")  # constant key for key schedule
_DEAL_CONSTS = [
    bytes.fromhex("0000000000000001"),
    bytes.fromhex("0000000000000002"),
    bytes.fromhex("0000000000000004"),
    bytes.fromhex("0000000000000008"),
]

def _deal_round_keys(master_key: bytes) -> List[bytes]:
    """
    Key schedule (подробнее см. Kelsey & Schneier, 1999):
      For 256-bit key (K0..K3), generate R0..R7:
        R0 = E(K0)
        R1 = E(K1 xor R0)
        R2 = E(K2 xor R1)
        R3 = E(K3 xor R2)
        R4 = E(K0 xor R3 xor 1)
        R5 = E(K1 xor R4 xor 2)
        R6 = E(K2 xor R5 xor 4)
        R7 = E(K3 xor R6 xor 8)

      For 192-bit key (K0..K2): 6 rounds/keys (R0..R5), аналогично:
        R0 = E(K0)
        R1 = E(K1 xor R0)
        R2 = E(K2 xor R1)
        R3 = E(K0 xor R2 xor 1)
        R4 = E(K1 xor R3 xor 2)
        R5 = E(K2 xor R4 xor 4)

      For 128-bit key (K0..K1): 6 rounds/keys (R0..R5), аналогично:
        R0 = E(K0)
        R1 = E(K1 xor R0)
        R2 = E(K0 xor R1 xor 1)
        R3 = E(K1 xor R2 xor 2)
        R4 = E(K0 xor R3 xor 4)
        R5 = E(K1 xor R4 xor 8)
    """
    if len(master_key) not in (16, 24, 32):
        raise ValueError("DEAL key must be 16/24/32 bytes")
    ks = DES(_DEAL_RSTAR)

    def E(x: bytes) -> bytes:
        return ks.encrypt_block(x)

    parts = [master_key[i:i+8] for i in range(0, len(master_key), 8)]
    if len(master_key) == 16:
        k0, k1 = parts
        r0 = E(k0)
        r1 = E(_xor_bytes(k1, r0))
        r2 = E(_xor_bytes(_xor_bytes(k0, r1), _DEAL_CONSTS[0]))
        r3 = E(_xor_bytes(_xor_bytes(k1, r2), _DEAL_CONSTS[1]))
        r4 = E(_xor_bytes(_xor_bytes(k0, r3), _DEAL_CONSTS[2]))
        r5 = E(_xor_bytes(_xor_bytes(k1, r4), _DEAL_CONSTS[3]))
        return [r0, r1, r2, r3, r4, r5]
    if len(master_key) == 24:
        k0, k1, k2 = parts
        r0 = E(k0)
        r1 = E(_xor_bytes(k1, r0))
        r2 = E(_xor_bytes(k2, r1))
        r3 = E(_xor_bytes(_xor_bytes(k0, r2), _DEAL_CONSTS[0]))
        r4 = E(_xor_bytes(_xor_bytes(k1, r3), _DEAL_CONSTS[1]))
        r5 = E(_xor_bytes(_xor_bytes(k2, r4), _DEAL_CONSTS[2]))
        return [r0, r1, r2, r3, r4, r5]
    # 32 bytes
    k0, k1, k2, k3 = parts
    r0 = E(k0)
    r1 = E(_xor_bytes(k1, r0))
    r2 = E(_xor_bytes(k2, r1))
    r3 = E(_xor_bytes(k3, r2))
    r4 = E(_xor_bytes(_xor_bytes(k0, r3), _DEAL_CONSTS[0]))
    r5 = E(_xor_bytes(_xor_bytes(k1, r4), _DEAL_CONSTS[1]))
    r6 = E(_xor_bytes(_xor_bytes(k2, r5), _DEAL_CONSTS[2]))
    r7 = E(_xor_bytes(_xor_bytes(k3, r6), _DEAL_CONSTS[3]))
    return [r0, r1, r2, r3, r4, r5, r6, r7]

class DEAL(BlockCipher):
    """
    DEAL: 128-bit block, rounds:
      - 128-bit key: 6 rounds
      - 192-bit key: 6 rounds
      - 256-bit key: 8 rounds

    Round structure (as described in literature, shown for 8 rounds):
      A = A xor E_{R0}(B)
      B = B xor E_{R1}(A)
      A = A xor E_{R2}(B)
      B = B xor E_{R3}(A)
      ...
    """
    block_size = 16

    def __init__(self, key: bytes):
        self.key = key
        self.round_keys = _deal_round_keys(key)
        self.rounds = len(self.round_keys)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("DEAL block must be 16 bytes")
        a = block[:8]
        b = block[8:]
        for j, rk in enumerate(self.round_keys):
            d = DES(rk)
            if j % 2 == 0:  # update A first (round 0)
                a = _xor_bytes(a, d.encrypt_block(b))
            else:
                b = _xor_bytes(b, d.encrypt_block(a))
        return a + b

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("DEAL block must be 16 bytes")
        a = block[:8]
        b = block[8:]
        for j in reversed(range(len(self.round_keys))):
            rk = self.round_keys[j]
            d = DES(rk)
            if j % 2 == 0:
                a = _xor_bytes(a, d.encrypt_block(b))
            else:
                b = _xor_bytes(b, d.encrypt_block(a))
        return a + b


# =============================================================================
# Modes of operation (bytes-level)
# =============================================================================

ModeName = Literal["ecb", "cbc", "pcbc", "cfb", "ofb", "ctr", "random_delta"]

def _require_iv(mode: ModeName) -> bool:
    return mode in ("cbc", "pcbc", "cfb", "ofb", "ctr", "random_delta")

def _is_parallelizable(mode: ModeName) -> bool:
    return mode in ("ecb", "ctr")

def ecb_crypt(cipher: BlockCipher, data: bytes, *, encrypt: bool, workers: int = 1) -> bytes:
    bs = cipher.block_size
    blocks = _chunks_exact(data, bs)
    func = cipher.encrypt_block if encrypt else cipher.decrypt_block
    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            out_blocks = list(ex.map(func, blocks))
    else:
        out_blocks = [func(b) for b in blocks]
    return b"".join(out_blocks)

def cbc_encrypt(cipher: BlockCipher, data: bytes, iv: bytes) -> bytes:
    bs = cipher.block_size
    _require_bytes(iv, bs, "IV")
    out = []
    prev = iv
    for blk in _chunks_exact(data, bs):
        x = _xor_bytes(blk, prev)
        c = cipher.encrypt_block(x)
        out.append(c)
        prev = c
    return b"".join(out)

def cbc_decrypt(cipher: BlockCipher, data: bytes, iv: bytes) -> bytes:
    bs = cipher.block_size
    _require_bytes(iv, bs, "IV")
    out = []
    prev = iv
    for c in _chunks_exact(data, bs):
        p = _xor_bytes(cipher.decrypt_block(c), prev)
        out.append(p)
        prev = c
    return b"".join(out)

def pcbc_encrypt(cipher: BlockCipher, data: bytes, iv: bytes) -> bytes:
    """
    PCBC (Propagating CBC):
      C_i = E(P_i xor C_{i-1} xor P_{i-1}), with C_{-1}=IV, P_{-1}=0...0
    """
    bs = cipher.block_size
    _require_bytes(iv, bs, "IV")
    out = []
    c_prev = iv
    p_prev = b"\x00" * bs
    for p in _chunks_exact(data, bs):
        x = _xor_bytes(_xor_bytes(p, c_prev), p_prev)
        c = cipher.encrypt_block(x)
        out.append(c)
        c_prev, p_prev = c, p
    return b"".join(out)

def pcbc_decrypt(cipher: BlockCipher, data: bytes, iv: bytes) -> bytes:
    bs = cipher.block_size
    _require_bytes(iv, bs, "IV")
    out = []
    c_prev = iv
    p_prev = b"\x00" * bs
    for c in _chunks_exact(data, bs):
        x = cipher.decrypt_block(c)
        p = _xor_bytes(_xor_bytes(x, c_prev), p_prev)
        out.append(p)
        c_prev, p_prev = c, p
    return b"".join(out)

def cfb_crypt(cipher: BlockCipher, data: bytes, iv: bytes, *, encrypt: bool) -> bytes:
    """
    CFB с размером сегмента = размер блока (CFB-64/CFB-128).
    Допускаем последний неполный сегмент.
    """
    bs = cipher.block_size
    _require_bytes(iv, bs, "IV")
    out = bytearray()
    reg = iv
    i = 0
    while i < len(data):
        seg = data[i:i+bs]
        ks = cipher.encrypt_block(reg)
        out_seg = _xor_bytes(seg, ks[:len(seg)])
        out += out_seg
        if encrypt:
            # регистр становится ciphertext сегментом, дополняем до bs нулями только если есть продолжение
            reg = (out_seg + b"\x00" * (bs - len(out_seg))) if len(out_seg) < bs else out_seg
        else:
            reg = (seg + b"\x00" * (bs - len(seg))) if len(seg) < bs else seg
        i += bs
    return bytes(out)

def ofb_crypt(cipher: BlockCipher, data: bytes, iv: bytes) -> bytes:
    """
    OFB: keystream = E(reg); reg = keystream; XOR с данными.
    """
    bs = cipher.block_size
    _require_bytes(iv, bs, "IV")
    out = bytearray()
    reg = iv
    i = 0
    while i < len(data):
        reg = cipher.encrypt_block(reg)
        seg = data[i:i+bs]
        out += _xor_bytes(seg, reg[:len(seg)])
        i += bs
    return bytes(out)

def ctr_crypt(cipher: BlockCipher, data: bytes, iv: bytes, *, workers: int = 1) -> bytes:
    """
    CTR: keystream = E(counter); counter += 1 (big-endian, modulo 2^(blocksize*8)).
    Поддерживает произвольную длину (последний блок может быть неполным).
    """
    bs = cipher.block_size
    _require_bytes(iv, bs, "counter")
    ctr0 = _int_from_bytes(iv)
    mod = 1 << (8 * bs)

    full_len = (len(data) // bs) * bs
    full = data[:full_len]
    tail = data[full_len:]

    blocks = _chunks_exact(full, bs) if full else []
    def process(i_blk: Tuple[int, bytes]) -> bytes:
        i, blk = i_blk
        ctr = (ctr0 + i) % mod
        ks = cipher.encrypt_block(_int_to_bytes(ctr, bs))
        return _xor_bytes(blk, ks)

    out = bytearray()
    if blocks:
        if workers > 1:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                out_blocks = list(ex.map(process, enumerate(blocks)))
        else:
            out_blocks = [process((i, b)) for i, b in enumerate(blocks)]
        out += b"".join(out_blocks)

    if tail:
        ctr = (ctr0 + len(blocks)) % mod
        ks = cipher.encrypt_block(_int_to_bytes(ctr, bs))
        out += _xor_bytes(tail, ks[:len(tail)])

    return bytes(out)

def random_delta_crypt(cipher: BlockCipher, data: bytes, iv: bytes, *, key_material: bytes) -> bytes:
    """
    Random Delta (кастомная вариация CTR):

    Счётчик увеличивается не на +1, а на псевдослучайное приращение Δ_i,
    полученное из SHA-256(key_material || iv || i).

    Детерминированный режим при фиксированных key_material и iv,
    поэтому шифрование/дешифрование совпадают (как в CTR/OFB).
    """
    bs = cipher.block_size
    _require_bytes(iv, bs, "IV/counter")
    nbits = 8 * bs
    mod = 1 << nbits

    ctr = _int_from_bytes(iv)
    out = bytearray()
    i_block = 0
    pos = 0
    while pos < len(data):
        seg = data[pos:pos+bs]
        ks = cipher.encrypt_block(_int_to_bytes(ctr, bs))
        out += _xor_bytes(seg, ks[:len(seg)])

        digest = hashlib.sha256(key_material + iv + i_block.to_bytes(8, "big")).digest()
        delta = int.from_bytes(digest[:bs], "big") % mod
        if delta == 0:
            delta = 1
        ctr = (ctr + delta) % mod

        i_block += 1
        pos += bs
    return bytes(out)

def crypt_data(
    cipher: BlockCipher,
    data: bytes,
    *,
    mode: ModeName,
    encrypt: bool,
    iv: Optional[bytes] = None,
    padding: Optional[Padding] = None,
    workers: int = 1,
    random_delta_key: Optional[bytes] = None,
) -> bytes:
    """
    Универсальное шифрование/дешифрование для bytes.

    Примечание:
    - Для ECB/CBC/PCBC при encrypt=True можно передать padding; при decrypt=True снимаем padding.
    - Для CFB/OFB/CTR/RandomDelta padding обычно не применяется; длина сохраняется.
    """
    bs = cipher.block_size

    if _require_iv(mode):
        iv = _require_bytes(iv, bs, "IV/counter")

    if encrypt and padding is not None and mode in ("ecb", "cbc", "pcbc"):
        data = padding.pad(data, bs)

    if (not encrypt) and mode in ("ecb", "cbc", "pcbc"):
        if len(data) % bs != 0:
            raise ValueError("Ciphertext length must be multiple of block size for this mode")

    if mode == "ecb":
        out = ecb_crypt(cipher, data, encrypt=encrypt, workers=workers)
    elif mode == "cbc":
        out = cbc_encrypt(cipher, data, iv) if encrypt else cbc_decrypt(cipher, data, iv)
    elif mode == "pcbc":
        out = pcbc_encrypt(cipher, data, iv) if encrypt else pcbc_decrypt(cipher, data, iv)
    elif mode == "cfb":
        out = cfb_crypt(cipher, data, iv, encrypt=encrypt)
    elif mode == "ofb":
        out = ofb_crypt(cipher, data, iv)
    elif mode == "ctr":
        out = ctr_crypt(cipher, data, iv, workers=workers)
    elif mode == "random_delta":
        if random_delta_key is None:
            raise ValueError("random_delta_key is required for random_delta mode")
        out = random_delta_crypt(cipher, data, iv, key_material=random_delta_key)
    else:
        raise ValueError(f"Unknown mode: {mode}")

    if (not encrypt) and padding is not None and mode in ("ecb", "cbc", "pcbc"):
        out = padding.unpad(out, bs)

    return out


# =============================================================================
# High-level Cipher wrapper
# =============================================================================

AlgoName = Literal["des", "3des", "deal"]

def make_algorithm(algo: AlgoName, key: bytes) -> BlockCipher:
    if algo == "des":
        return DES(key)
    if algo == "3des":
        return TripleDES(key)
    if algo == "deal":
        return DEAL(key)
    raise ValueError(f"Unknown algorithm: {algo}")

@dataclass
class CipherConfig:
    algorithm: AlgoName
    mode: ModeName
    padding: Optional[str] = None  # name from PADDING_MAP
    key: bytes = b""
    iv: Optional[bytes] = None
    workers: int = 1
    random_delta_key: Optional[bytes] = None  # if None and mode=random_delta => derive from key

class Cipher:
    """
    Удобная "обёртка" над блочным шифром, режимом и паддингом.
    """

    def __init__(self, cfg: CipherConfig):
        self.cfg = cfg
        self.engine = make_algorithm(cfg.algorithm, cfg.key)
        self.bs = self.engine.block_size
        self.padding_obj: Optional[Padding] = None
        if cfg.padding is not None:
            if cfg.padding not in PADDING_MAP:
                raise ValueError(f"Unknown padding: {cfg.padding}")
            self.padding_obj = PADDING_MAP[cfg.padding]
        if cfg.mode == "random_delta" and cfg.random_delta_key is None:
            # Детерминированное "key_material" из ключа (не стандарт!)
            self.cfg.random_delta_key = hashlib.sha256(cfg.key).digest()

    def encrypt(self, data: bytes) -> Tuple[bytes, Optional[bytes]]:
        """
        Возвращает (ciphertext, iv_used). Для режимов с IV, если IV не задан — генерируем.
        """
        iv = self.cfg.iv
        if _require_iv(self.cfg.mode) and iv is None:
            iv = secrets.token_bytes(self.bs)
        out = crypt_data(
            self.engine, data,
            mode=self.cfg.mode,
            encrypt=True,
            iv=iv,
            padding=self.padding_obj,
            workers=self.cfg.workers,
            random_delta_key=self.cfg.random_delta_key,
        )
        return out, iv

    def decrypt(self, data: bytes, *, iv: Optional[bytes] = None) -> bytes:
        """
        Дешифрует bytes. IV берём из параметра или из конфигурации.
        """
        use_iv = iv if iv is not None else self.cfg.iv
        return crypt_data(
            self.engine, data,
            mode=self.cfg.mode,
            encrypt=False,
            iv=use_iv,
            padding=self.padding_obj,
            workers=self.cfg.workers,
            random_delta_key=self.cfg.random_delta_key,
        )


# =============================================================================
# File format (simple header)
# =============================================================================

MAGIC = b"SYMCRYP1"   # 8 bytes
VERSION = 1

_ALGO_ID: Dict[AlgoName, int] = {"des": 1, "3des": 2, "deal": 3}
_ID_ALGO: Dict[int, AlgoName] = {v: k for k, v in _ALGO_ID.items()}

_MODE_ID: Dict[ModeName, int] = {"ecb": 1, "cbc": 2, "pcbc": 3, "cfb": 4, "ofb": 5, "ctr": 6, "random_delta": 7}
_ID_MODE: Dict[int, ModeName] = {v: k for k, v in _MODE_ID.items()}

_PAD_ID: Dict[Optional[str], int] = {None: 0, "zeros": 1, "ansix923": 2, "pkcs7": 3, "iso10126": 4}
_ID_PAD: Dict[int, Optional[str]] = {v: k for k, v in _PAD_ID.items()}

# magic(8) version(1) algo(1) mode(1) pad(1) block_size(1) iv_len(1) orig_len(8)
_HDR = struct.Struct(">8sBBBBBBQ")

def _write_header(f, *, algo: AlgoName, mode: ModeName, padding: Optional[str], block_size: int, iv: bytes, orig_len: int) -> None:
    if padding not in _PAD_ID:
        raise ValueError(f"Unsupported padding for header: {padding}")
    iv_len = len(iv)
    if iv_len > 255:
        raise ValueError("IV too long")
    header = _HDR.pack(MAGIC, VERSION, _ALGO_ID[algo], _MODE_ID[mode], _PAD_ID[padding], block_size, iv_len, orig_len)
    f.write(header)
    if iv_len:
        f.write(iv)

def _read_header(f) -> Tuple[AlgoName, ModeName, Optional[str], int, bytes, int]:
    raw = f.read(_HDR.size)
    if len(raw) != _HDR.size:
        raise ValueError("File too short or missing header")
    magic, ver, algo_id, mode_id, pad_id, bs, iv_len, orig_len = _HDR.unpack(raw)
    if magic != MAGIC:
        raise ValueError("Bad magic; not a symcrypto file")
    if ver != VERSION:
        raise ValueError(f"Unsupported version: {ver}")
    if algo_id not in _ID_ALGO or mode_id not in _ID_MODE or pad_id not in _ID_PAD:
        raise ValueError("Bad header fields")
    iv = f.read(iv_len) if iv_len else b""
    if len(iv) != iv_len:
        raise ValueError("Truncated IV in header")
    return _ID_ALGO[algo_id], _ID_MODE[mode_id], _ID_PAD[pad_id], bs, iv, orig_len


# =============================================================================
# File encryption/decryption (streaming, sync + async)
# =============================================================================

def encrypt_file_sync(
    in_path: str,
    out_path: str,
    *,
    algorithm: AlgoName,
    key: bytes,
    mode: ModeName,
    padding: Optional[str] = None,
    iv: Optional[bytes] = None,
    workers: int = 1,
    chunk_size: int = 1 << 20,
    random_delta_key: Optional[bytes] = None,
) -> bytes:
    """
    Синхронное шифрование файла. Возвращает использованный IV (или b'' для ECB).
    Пишет заголовок, чтобы decrypt_file_* смог восстановить параметры.
    """
    engine = make_algorithm(algorithm, key)
    bs = engine.block_size

    if _require_iv(mode):
        if iv is None:
            iv = secrets.token_bytes(bs)
        if len(iv) != bs:
            raise ValueError("IV length must equal block size")
    else:
        iv = b""

    pad_name = padding if mode in ("ecb", "cbc", "pcbc") else None
    pad_obj = PADDING_MAP[pad_name] if pad_name else None

    if mode == "random_delta" and random_delta_key is None:
        random_delta_key = hashlib.sha256(key).digest()

    orig_len = os.path.getsize(in_path)

    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        _write_header(fout, algo=algorithm, mode=mode, padding=pad_name, block_size=bs, iv=iv, orig_len=orig_len)

        buf = b""

        # State variables for feedback modes
        c_prev = iv if mode in ("cbc", "pcbc") else b""
        p_prev = b"\x00" * bs
        reg = iv if mode in ("cfb", "ofb") else b""
        ctr = _int_from_bytes(iv) if mode == "ctr" else 0
        rd_ctr = _int_from_bytes(iv) if mode == "random_delta" else 0
        rd_i = 0

        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            buf += chunk

            # Process as many full blocks as possible (keep remainder in buf)
            if mode in ("ecb", "cbc", "pcbc"):
                n_full = (len(buf) // bs) * bs
                if n_full == 0:
                    continue
                full = buf[:n_full]
                buf = buf[n_full:]

                if mode == "ecb":
                    fout.write(ecb_crypt(engine, full, encrypt=True, workers=workers))
                elif mode == "cbc":
                    # stream CBC encrypt over full blocks
                    for p in _chunks_exact(full, bs):
                        x = _xor_bytes(p, c_prev)
                        c_prev = engine.encrypt_block(x)
                        fout.write(c_prev)
                else:  # pcbc
                    for p in _chunks_exact(full, bs):
                        x = _xor_bytes(_xor_bytes(p, c_prev), p_prev)
                        c = engine.encrypt_block(x)
                        fout.write(c)
                        c_prev, p_prev = c, p

            elif mode == "cfb":
                # full-block CFB, keep remainder for final partial
                n_full = (len(buf) // bs) * bs
                full = buf[:n_full]
                buf = buf[n_full:]
                for p in _chunks_exact(full, bs):
                    ks = engine.encrypt_block(reg)
                    c = _xor_bytes(p, ks)
                    fout.write(c)
                    reg = c

            elif mode == "ofb":
                n_full = (len(buf) // bs) * bs
                full = buf[:n_full]
                buf = buf[n_full:]
                for p in _chunks_exact(full, bs):
                    reg = engine.encrypt_block(reg)
                    fout.write(_xor_bytes(p, reg))

            elif mode == "ctr":
                n_full = (len(buf) // bs) * bs
                full = buf[:n_full]
                buf = buf[n_full:]
                if full:
                    iv_chunk = _int_to_bytes(ctr, bs)
                    fout.write(ctr_crypt(engine, full, iv_chunk, workers=workers))
                    ctr = (ctr + (len(full) // bs)) % (1 << (8 * bs))

            elif mode == "random_delta":
                n_full = (len(buf) // bs) * bs
                full = buf[:n_full]
                buf = buf[n_full:]
                if full:
                    for p in _chunks_exact(full, bs):
                        ks = engine.encrypt_block(_int_to_bytes(rd_ctr, bs))
                        fout.write(_xor_bytes(p, ks))
                        digest = hashlib.sha256(random_delta_key + iv + rd_i.to_bytes(8, "big")).digest()  # type: ignore[arg-type]
                        delta = int.from_bytes(digest[:bs], "big") % (1 << (8 * bs))
                        if delta == 0:
                            delta = 1
                        rd_ctr = (rd_ctr + delta) % (1 << (8 * bs))
                        rd_i += 1
            else:
                raise ValueError(f"Unknown mode: {mode}")

        # Finalize (handle remainder)
        if mode in ("ecb", "cbc", "pcbc"):
            if pad_obj is None:
                raise ValueError("padding is required for ECB/CBC/PCBC file encryption")
            final = pad_obj.pad(buf, bs)
            if mode == "ecb":
                fout.write(ecb_crypt(engine, final, encrypt=True, workers=workers))
            elif mode == "cbc":
                for p in _chunks_exact(final, bs):
                    x = _xor_bytes(p, c_prev)
                    c_prev = engine.encrypt_block(x)
                    fout.write(c_prev)
            else:  # pcbc
                for p in _chunks_exact(final, bs):
                    x = _xor_bytes(_xor_bytes(p, c_prev), p_prev)
                    c = engine.encrypt_block(x)
                    fout.write(c)
                    c_prev, p_prev = c, p

        elif mode == "cfb":
            if buf:
                ks = engine.encrypt_block(reg)
                c = _xor_bytes(buf, ks[:len(buf)])
                fout.write(c)
        elif mode == "ofb":
            if buf:
                reg = engine.encrypt_block(reg)
                fout.write(_xor_bytes(buf, reg[:len(buf)]))
        elif mode == "ctr":
            if buf:
                ks = engine.encrypt_block(_int_to_bytes(ctr, bs))
                fout.write(_xor_bytes(buf, ks[:len(buf)]))
        elif mode == "random_delta":
            if buf:
                ks = engine.encrypt_block(_int_to_bytes(rd_ctr, bs))
                fout.write(_xor_bytes(buf, ks[:len(buf)]))
        else:
            pass

    return iv

def decrypt_file_sync(
    in_path: str,
    out_path: str,
    *,
    key: bytes,
    workers: int = 1,
    chunk_size: int = 1 << 20,
    random_delta_key: Optional[bytes] = None,
) -> None:
    """
    Синхронная расшифровка файла, ожидается заголовок symcrypto.
    """
    with open(in_path, "rb") as fin:
        algo, mode, pad_name, bs, iv, orig_len = _read_header(fin)
        engine = make_algorithm(algo, key)
        if engine.block_size != bs:
            raise ValueError("Block size mismatch (wrong key/algorithm?)")

        pad_obj = PADDING_MAP[pad_name] if pad_name else None
        if mode == "random_delta" and random_delta_key is None:
            random_delta_key = hashlib.sha256(key).digest()

        with open(out_path, "wb") as fout:
            buf = b""
            written = 0

            # State for feedback modes
            c_prev = iv if mode in ("cbc", "pcbc") else b""
            p_prev = b"\x00" * bs
            reg = iv if mode in ("cfb", "ofb") else b""
            ctr = _int_from_bytes(iv) if mode == "ctr" else 0
            rd_ctr = _int_from_bytes(iv) if mode == "random_delta" else 0
            rd_i = 0

            # For padding modes, keep tail so we can unpad at the end.
            tail_plain = b""

            def _write_plain(data: bytes) -> None:
                nonlocal written
                if not data:
                    return
                remaining = orig_len - written
                if remaining <= 0:
                    return
                chunk = data[:remaining]
                fout.write(chunk)
                written += len(chunk)

            while True:
                chunk = fin.read(chunk_size)
                if not chunk:
                    break
                buf += chunk

                if mode in ("ecb", "cbc", "pcbc"):
                    if len(buf) < bs:
                        continue
                    n_full = (len(buf) // bs) * bs
                    full = buf[:n_full]
                    buf = buf[n_full:]
                    # decrypt full blocks -> plaintext
                    if mode == "ecb":
                        plain = ecb_crypt(engine, full, encrypt=False, workers=workers)
                    elif mode == "cbc":
                        outp = bytearray()
                        for c in _chunks_exact(full, bs):
                            p = _xor_bytes(engine.decrypt_block(c), c_prev)
                            outp += p
                            c_prev = c
                        plain = bytes(outp)
                    else:  # pcbc
                        outp = bytearray()
                        for c in _chunks_exact(full, bs):
                            x = engine.decrypt_block(c)
                            p = _xor_bytes(_xor_bytes(x, c_prev), p_prev)
                            outp += p
                            c_prev, p_prev = c, p
                        plain = bytes(outp)

                    # buffering for unpadding: keep last block at least
                    tail_plain += plain
                    if len(tail_plain) > 2 * bs:
                        _write_plain(tail_plain[:-bs])
                        tail_plain = tail_plain[-bs:]

                elif mode == "cfb":
                    # decrypt blocks (full) and stream-write, no padding
                    n_full = (len(buf) // bs) * bs
                    full = buf[:n_full]
                    buf = buf[n_full:]
                    for c in _chunks_exact(full, bs):
                        ks = engine.encrypt_block(reg)
                        p = _xor_bytes(c, ks)
                        reg = c
                        _write_plain(p)

                elif mode == "ofb":
                    n_full = (len(buf) // bs) * bs
                    full = buf[:n_full]
                    buf = buf[n_full:]
                    for c in _chunks_exact(full, bs):
                        reg = engine.encrypt_block(reg)
                        _write_plain(_xor_bytes(c, reg))

                elif mode == "ctr":
                    n_full = (len(buf) // bs) * bs
                    full = buf[:n_full]
                    buf = buf[n_full:]
                    if full:
                        iv_chunk = _int_to_bytes(ctr, bs)
                        plain = ctr_crypt(engine, full, iv_chunk, workers=workers)
                        ctr = (ctr + (len(full) // bs)) % (1 << (8 * bs))
                        _write_plain(plain)

                elif mode == "random_delta":
                    n_full = (len(buf) // bs) * bs
                    full = buf[:n_full]
                    buf = buf[n_full:]
                    if full:
                        for c in _chunks_exact(full, bs):
                            ks = engine.encrypt_block(_int_to_bytes(rd_ctr, bs))
                            p = _xor_bytes(c, ks)
                            _write_plain(p)
                            digest = hashlib.sha256(random_delta_key + iv + rd_i.to_bytes(8, "big")).digest()  # type: ignore[arg-type]
                            delta = int.from_bytes(digest[:bs], "big") % (1 << (8 * bs))
                            if delta == 0:
                                delta = 1
                            rd_ctr = (rd_ctr + delta) % (1 << (8 * bs))
                            rd_i += 1
                else:
                    raise ValueError(f"Unknown mode: {mode}")

            # finalize remainder
            if mode in ("ecb", "cbc", "pcbc"):
                if buf:
                    raise ValueError("Truncated ciphertext (not full blocks)")
                if pad_obj is None:
                    raise ValueError("Missing padding info in header (expected for ECB/CBC/PCBC)")
                # unpad remaining tail_plain and write
                try:
                    unp = pad_obj.unpad(tail_plain, bs)
                except PaddingError:
                    # если не сошлось — всё равно попытаемся восстановить длину по orig_len
                    unp = tail_plain
                # Для zeros паддинга однозначность обеспечиваем orig_len
                _write_plain(unp)
            elif mode == "cfb":
                if buf:
                    ks = engine.encrypt_block(reg)
                    p = _xor_bytes(buf, ks[:len(buf)])
                    _write_plain(p)
            elif mode == "ofb":
                if buf:
                    reg = engine.encrypt_block(reg)
                    _write_plain(_xor_bytes(buf, reg[:len(buf)]))
            elif mode == "ctr":
                if buf:
                    ks = engine.encrypt_block(_int_to_bytes(ctr, bs))
                    _write_plain(_xor_bytes(buf, ks[:len(buf)]))
            elif mode == "random_delta":
                if buf:
                    ks = engine.encrypt_block(_int_to_bytes(rd_ctr, bs))
                    _write_plain(_xor_bytes(buf, ks[:len(buf)]))
            else:
                pass

            # sanity: if written < orig_len, file was shorter than expected; that's ok (orig_len is upper bound).
            # If written > orig_len, _write_plain already truncated.

async def encrypt_file_async(
    in_path: str,
    out_path: str,
    *,
    algorithm: AlgoName,
    key: bytes,
    mode: ModeName,
    padding: Optional[str] = None,
    iv: Optional[bytes] = None,
    workers: int = 1,
    chunk_size: int = 1 << 20,
    random_delta_key: Optional[bytes] = None,
) -> bytes:
    """
    Асинхронная версия encrypt_file_sync (aiofiles required).
    """
    if aiofiles is None:
        raise RuntimeError("aiofiles is not installed; install it to use async file API")

    engine = make_algorithm(algorithm, key)
    bs = engine.block_size

    if _require_iv(mode):
        if iv is None:
            iv = secrets.token_bytes(bs)
        if len(iv) != bs:
            raise ValueError("IV length must equal block size")
    else:
        iv = b""

    pad_name = padding if mode in ("ecb", "cbc", "pcbc") else None
    pad_obj = PADDING_MAP[pad_name] if pad_name else None

    if mode == "random_delta" and random_delta_key is None:
        random_delta_key = hashlib.sha256(key).digest()

    orig_len = os.path.getsize(in_path)

    async with aiofiles.open(in_path, "rb") as fin, aiofiles.open(out_path, "wb") as fout:
        await fout.write(_HDR.pack(MAGIC, VERSION, _ALGO_ID[algorithm], _MODE_ID[mode], _PAD_ID[pad_name], bs, len(iv), orig_len))
        if iv:
            await fout.write(iv)

        buf = b""
        c_prev = iv if mode in ("cbc", "pcbc") else b""
        p_prev = b"\x00" * bs
        reg = iv if mode in ("cfb", "ofb") else b""
        ctr = _int_from_bytes(iv) if mode == "ctr" else 0
        rd_ctr = _int_from_bytes(iv) if mode == "random_delta" else 0
        rd_i = 0

        while True:
            chunk = await fin.read(chunk_size)
            if not chunk:
                break
            buf += chunk

            if mode in ("ecb", "cbc", "pcbc"):
                n_full = (len(buf) // bs) * bs
                if n_full == 0:
                    continue
                full = buf[:n_full]
                buf = buf[n_full:]
                if mode == "ecb":
                    out = ecb_crypt(engine, full, encrypt=True, workers=workers)
                    await fout.write(out)
                elif mode == "cbc":
                    for p in _chunks_exact(full, bs):
                        x = _xor_bytes(p, c_prev)
                        c_prev = engine.encrypt_block(x)
                        await fout.write(c_prev)
                else:
                    for p in _chunks_exact(full, bs):
                        x = _xor_bytes(_xor_bytes(p, c_prev), p_prev)
                        c = engine.encrypt_block(x)
                        await fout.write(c)
                        c_prev, p_prev = c, p

            elif mode == "cfb":
                n_full = (len(buf) // bs) * bs
                full = buf[:n_full]
                buf = buf[n_full:]
                for p in _chunks_exact(full, bs):
                    ks = engine.encrypt_block(reg)
                    c = _xor_bytes(p, ks)
                    await fout.write(c)
                    reg = c

            elif mode == "ofb":
                n_full = (len(buf) // bs) * bs
                full = buf[:n_full]
                buf = buf[n_full:]
                for p in _chunks_exact(full, bs):
                    reg = engine.encrypt_block(reg)
                    await fout.write(_xor_bytes(p, reg))

            elif mode == "ctr":
                n_full = (len(buf) // bs) * bs
                full = buf[:n_full]
                buf = buf[n_full:]
                if full:
                    iv_chunk = _int_to_bytes(ctr, bs)
                    out = ctr_crypt(engine, full, iv_chunk, workers=workers)
                    await fout.write(out)
                    ctr = (ctr + (len(full) // bs)) % (1 << (8 * bs))

            elif mode == "random_delta":
                n_full = (len(buf) // bs) * bs
                full = buf[:n_full]
                buf = buf[n_full:]
                if full:
                    for p in _chunks_exact(full, bs):
                        ks = engine.encrypt_block(_int_to_bytes(rd_ctr, bs))
                        await fout.write(_xor_bytes(p, ks))
                        digest = hashlib.sha256(random_delta_key + iv + rd_i.to_bytes(8, "big")).digest()  # type: ignore[arg-type]
                        delta = int.from_bytes(digest[:bs], "big") % (1 << (8 * bs))
                        if delta == 0:
                            delta = 1
                        rd_ctr = (rd_ctr + delta) % (1 << (8 * bs))
                        rd_i += 1
            else:
                raise ValueError(f"Unknown mode: {mode}")

        # finalize
        if mode in ("ecb", "cbc", "pcbc"):
            if pad_obj is None:
                raise ValueError("padding is required for ECB/CBC/PCBC file encryption")
            final = pad_obj.pad(buf, bs)
            if mode == "ecb":
                await fout.write(ecb_crypt(engine, final, encrypt=True, workers=workers))
            elif mode == "cbc":
                for p in _chunks_exact(final, bs):
                    x = _xor_bytes(p, c_prev)
                    c_prev = engine.encrypt_block(x)
                    await fout.write(c_prev)
            else:
                for p in _chunks_exact(final, bs):
                    x = _xor_bytes(_xor_bytes(p, c_prev), p_prev)
                    c = engine.encrypt_block(x)
                    await fout.write(c)
                    c_prev, p_prev = c, p
        elif mode == "cfb":
            if buf:
                ks = engine.encrypt_block(reg)
                await fout.write(_xor_bytes(buf, ks[:len(buf)]))
        elif mode == "ofb":
            if buf:
                reg = engine.encrypt_block(reg)
                await fout.write(_xor_bytes(buf, reg[:len(buf)]))
        elif mode == "ctr":
            if buf:
                ks = engine.encrypt_block(_int_to_bytes(ctr, bs))
                await fout.write(_xor_bytes(buf, ks[:len(buf)]))
        elif mode == "random_delta":
            if buf:
                ks = engine.encrypt_block(_int_to_bytes(rd_ctr, bs))
                await fout.write(_xor_bytes(buf, ks[:len(buf)]))

    return iv

async def decrypt_file_async(
    in_path: str,
    out_path: str,
    *,
    key: bytes,
    workers: int = 1,
    chunk_size: int = 1 << 20,
    random_delta_key: Optional[bytes] = None,
) -> None:
    """
    Асинхронная версия decrypt_file_sync (aiofiles required).
    """
    if aiofiles is None:
        raise RuntimeError("aiofiles is not installed; install it to use async file API")

    async with aiofiles.open(in_path, "rb") as fin:
        raw = await fin.read(_HDR.size)
        if len(raw) != _HDR.size:
            raise ValueError("File too short or missing header")
        magic, ver, algo_id, mode_id, pad_id, bs, iv_len, orig_len = _HDR.unpack(raw)
        if magic != MAGIC or ver != VERSION:
            raise ValueError("Bad/unsupported header")
        algo = _ID_ALGO.get(algo_id)
        mode = _ID_MODE.get(mode_id)
        pad_name = _ID_PAD.get(pad_id)
        if algo is None or mode is None:
            raise ValueError("Bad header fields")
        iv = await fin.read(iv_len) if iv_len else b""
        if len(iv) != iv_len:
            raise ValueError("Truncated IV in header")

        engine = make_algorithm(algo, key)
        if engine.block_size != bs:
            raise ValueError("Block size mismatch (wrong key/algorithm?)")

        pad_obj = PADDING_MAP[pad_name] if pad_name else None
        if mode == "random_delta" and random_delta_key is None:
            random_delta_key = hashlib.sha256(key).digest()

        async with aiofiles.open(out_path, "wb") as fout:
            buf = b""
            written = 0
            c_prev = iv if mode in ("cbc", "pcbc") else b""
            p_prev = b"\x00" * bs
            reg = iv if mode in ("cfb", "ofb") else b""
            ctr = _int_from_bytes(iv) if mode == "ctr" else 0
            rd_ctr = _int_from_bytes(iv) if mode == "random_delta" else 0
            rd_i = 0
            tail_plain = b""

            async def _write_plain(data: bytes) -> None:
                nonlocal written
                if not data:
                    return
                remaining = orig_len - written
                if remaining <= 0:
                    return
                chunk = data[:remaining]
                await fout.write(chunk)
                written += len(chunk)

            while True:
                chunk = await fin.read(chunk_size)
                if not chunk:
                    break
                buf += chunk

                if mode in ("ecb", "cbc", "pcbc"):
                    if len(buf) < bs:
                        continue
                    n_full = (len(buf) // bs) * bs
                    full = buf[:n_full]
                    buf = buf[n_full:]
                    if mode == "ecb":
                        plain = ecb_crypt(engine, full, encrypt=False, workers=workers)
                    elif mode == "cbc":
                        outp = bytearray()
                        for c in _chunks_exact(full, bs):
                            p = _xor_bytes(engine.decrypt_block(c), c_prev)
                            outp += p
                            c_prev = c
                        plain = bytes(outp)
                    else:
                        outp = bytearray()
                        for c in _chunks_exact(full, bs):
                            x = engine.decrypt_block(c)
                            p = _xor_bytes(_xor_bytes(x, c_prev), p_prev)
                            outp += p
                            c_prev, p_prev = c, p
                        plain = bytes(outp)
                    tail_plain += plain
                    if len(tail_plain) > 2 * bs:
                        await _write_plain(tail_plain[:-bs])
                        tail_plain = tail_plain[-bs:]

                elif mode == "cfb":
                    n_full = (len(buf) // bs) * bs
                    full = buf[:n_full]
                    buf = buf[n_full:]
                    for c in _chunks_exact(full, bs):
                        ks = engine.encrypt_block(reg)
                        p = _xor_bytes(c, ks)
                        reg = c
                        await _write_plain(p)

                elif mode == "ofb":
                    n_full = (len(buf) // bs) * bs
                    full = buf[:n_full]
                    buf = buf[n_full:]
                    for c in _chunks_exact(full, bs):
                        reg = engine.encrypt_block(reg)
                        await _write_plain(_xor_bytes(c, reg))

                elif mode == "ctr":
                    n_full = (len(buf) // bs) * bs
                    full = buf[:n_full]
                    buf = buf[n_full:]
                    if full:
                        iv_chunk = _int_to_bytes(ctr, bs)
                        plain = ctr_crypt(engine, full, iv_chunk, workers=workers)
                        ctr = (ctr + (len(full) // bs)) % (1 << (8 * bs))
                        await _write_plain(plain)

                elif mode == "random_delta":
                    n_full = (len(buf) // bs) * bs
                    full = buf[:n_full]
                    buf = buf[n_full:]
                    if full:
                        for c in _chunks_exact(full, bs):
                            ks = engine.encrypt_block(_int_to_bytes(rd_ctr, bs))
                            p = _xor_bytes(c, ks)
                            await _write_plain(p)
                            digest = hashlib.sha256(random_delta_key + iv + rd_i.to_bytes(8, "big")).digest()  # type: ignore[arg-type]
                            delta = int.from_bytes(digest[:bs], "big") % (1 << (8 * bs))
                            if delta == 0:
                                delta = 1
                            rd_ctr = (rd_ctr + delta) % (1 << (8 * bs))
                            rd_i += 1
                else:
                    raise ValueError(f"Unknown mode: {mode}")

            # finalize
            if mode in ("ecb", "cbc", "pcbc"):
                if buf:
                    raise ValueError("Truncated ciphertext (not full blocks)")
                if pad_obj is None:
                    raise ValueError("Missing padding info in header (expected for ECB/CBC/PCBC)")
                try:
                    unp = pad_obj.unpad(tail_plain, bs)
                except PaddingError:
                    unp = tail_plain
                await _write_plain(unp)
            elif mode == "cfb":
                if buf:
                    ks = engine.encrypt_block(reg)
                    await _write_plain(_xor_bytes(buf, ks[:len(buf)]))
            elif mode == "ofb":
                if buf:
                    reg = engine.encrypt_block(reg)
                    await _write_plain(_xor_bytes(buf, reg[:len(buf)]))
            elif mode == "ctr":
                if buf:
                    ks = engine.encrypt_block(_int_to_bytes(ctr, bs))
                    await _write_plain(_xor_bytes(buf, ks[:len(buf)]))
            elif mode == "random_delta":
                if buf:
                    ks = engine.encrypt_block(_int_to_bytes(rd_ctr, bs))
                    await _write_plain(_xor_bytes(buf, ks[:len(buf)]))


# =============================================================================
# CLI
# =============================================================================

def _parse_hex(s: str) -> bytes:
    s = s.strip().lower().replace("0x", "")
    if len(s) % 2 == 1:
        s = "0" + s
    return bytes.fromhex(s)

def _format_hex(b: bytes) -> str:
    return b.hex()

def _cli(argv: Optional[List[str]] = None) -> int:
    import argparse

    p = argparse.ArgumentParser(prog="symcrypto", description="DES / 3DES / DEAL reference implementation")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_common(sp):
        sp.add_argument("-i", "--in", dest="inp", required=True, help="input file path")
        sp.add_argument("-o", "--out", dest="out", required=True, help="output file path")
        sp.add_argument("--key-hex", dest="key_hex", required=True, help="key in hex (DES=16hex, 3DES=32/48hex, DEAL=32/48/64hex)")
        sp.add_argument("--workers", type=int, default=1, help="thread workers for ECB/CTR")
        sp.add_argument("--chunk-size", type=int, default=1<<20, help="I/O chunk size")
        sp.add_argument("--random-delta-key-hex", default=None, help="optional key_material for random_delta (hex)")

    e = sub.add_parser("encrypt", help="encrypt file (writes header)")
    add_common(e)
    e.add_argument("--algo", choices=["des","3des","deal"], required=True)
    e.add_argument("--mode", choices=["ecb","cbc","pcbc","cfb","ofb","ctr","random_delta"], required=True)
    e.add_argument("--padding", choices=["zeros","ansix923","pkcs7","iso10126"], default="pkcs7", help="used only for ECB/CBC/PCBC")
    e.add_argument("--iv-hex", default=None, help="IV/counter in hex (optional; auto-generated when needed)")
    e.add_argument("--print-iv", action="store_true", help="print IV used (hex) to stdout")

    d = sub.add_parser("decrypt", help="decrypt file (reads header)")
    add_common(d)

    args = p.parse_args(argv)

    key = _parse_hex(args.key_hex)
    rnd_key = _parse_hex(args.random_delta_key_hex) if args.random_delta_key_hex else None

    if args.cmd == "encrypt":
        algo = args.algo
        mode = args.mode
        iv = _parse_hex(args.iv_hex) if args.iv_hex else None
        pad = args.padding if mode in ("ecb","cbc","pcbc") else None
        used_iv = encrypt_file_sync(
            args.inp, args.out,
            algorithm=algo,
            key=key,
            mode=mode,
            padding=pad,
            iv=iv,
            workers=args.workers,
            chunk_size=args.chunk_size,
            random_delta_key=rnd_key,
        )
        if args.print_iv and used_iv:
            print(_format_hex(used_iv))
        return 0

    if args.cmd == "decrypt":
        decrypt_file_sync(
            args.inp, args.out,
            key=key,
            workers=args.workers,
            chunk_size=args.chunk_size,
            random_delta_key=rnd_key,
        )
        return 0

    return 2


# =============================================================================
# Examples
# =============================================================================

def _example_bytes() -> None:
    print("=== Example: bytes ===")
    key3 = bytes.fromhex("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123")
    cfg = CipherConfig(algorithm="3des", mode="cbc", padding="pkcs7", key=key3, iv=bytes.fromhex("0001020304050607"))
    c = Cipher(cfg)
    pt = b"Hello, world! (binary-safe)\x00\xff"
    ct, iv_used = c.encrypt(pt)
    rt = c.decrypt(ct, iv=iv_used)
    assert rt == pt
    print("OK:", ct.hex())

def _example_files() -> None:
    """
    Пример для .txt и .jpg файлов:

    # 1) Encrypt .txt (CBC+PKCS7, 3DES)
    python -m symcrypto encrypt -i example.txt -o example.txt.enc \
        --algo 3des --mode cbc --padding pkcs7 \
        --key-hex 0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123 \
        --print-iv

    # 2) Decrypt back
    python -m symcrypto decrypt -i example.txt.enc -o example.txt.dec \
        --key-hex 0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123

    # 3) Encrypt .jpg (CTR, DES)
    python -m symcrypto encrypt -i image.jpg -o image.jpg.enc \
        --algo des --mode ctr \
        --key-hex 133457799BBCDFF1 \
        --print-iv

    # 4) Decrypt back
    python -m symcrypto decrypt -i image.jpg.enc -o image.jpg.dec \
        --key-hex 133457799BBCDFF1
    """
    pass


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_cli())
