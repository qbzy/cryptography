# padding.py
from __future__ import annotations
from dataclasses import dataclass
from typing import Literal
import secrets

PaddingName = Literal["zeros", "x923", "pkcs7", "iso10126"]

def pad(data: bytes, block_size: int, mode: PaddingName) -> bytes:
    if block_size <= 0:
        raise ValueError("block_size must be > 0")
    rem = len(data) % block_size
    padlen = block_size - rem if rem != 0 else block_size

    if mode == "zeros":
        return data + b"\x00" * padlen
    if mode == "x923":
        return data + (b"\x00" * (padlen - 1)) + bytes([padlen])
    if mode == "pkcs7":
        return data + bytes([padlen]) * padlen
    if mode == "iso10126":
        return data + secrets.token_bytes(padlen - 1) + bytes([padlen])
    raise ValueError("unknown padding")

def unpad(padded: bytes, block_size: int, mode: PaddingName) -> bytes:
    if len(padded) == 0 or len(padded) % block_size != 0:
        raise ValueError("bad padded length")

    if mode == "zeros":
        # НЕстрого обратимо без исходной длины. В file_crypto.py мы храним orig_len в заголовке.
        return padded.rstrip(b"\x00")

    padlen = padded[-1]
    if padlen < 1 or padlen > block_size:
        raise ValueError("bad padding length")

    if mode == "x923":
        if padded[-padlen:-1] != b"\x00" * (padlen - 1):
            raise ValueError("bad X9.23 padding")
        return padded[:-padlen]

    if mode == "pkcs7":
        if padded[-padlen:] != bytes([padlen]) * padlen:
            raise ValueError("bad PKCS7 padding")
        return padded[:-padlen]

    if mode == "iso10126":
        # первые padlen-1 байт случайные, не проверяем
        return padded[:-padlen]

    raise ValueError("unknown padding")
