# rsa_file_crypto.py
"""
Не обязательный для твоих требований пункт, но полезен для демонстрации RSA на файлах.
Важно: RSA медленный для больших файлов.

Тут исправлены гонки:
- header пишется ДО запуска writer
- plaintext_size передаётся writer через Event

Шифрование блоковое:
- k = ceil(bitlen(n)/8)
- plaintext block <= k-2 bytes
- encode: [len:1][data][zeros..] => k-1 bytes => int < 256^(k-1)
- RSA => ciphertext block ровно k bytes
"""

from __future__ import annotations

import asyncio
import hashlib
import struct
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Dict, Optional, Tuple, List

from rsa_core import RSAService, RSAPublicKey, RSAPrivateKey

MAGIC = b"RSF1"
VERSION = 1
HEADER_STRUCT = struct.Struct(">4sBBH32sQ")  # magic, ver, flags, k, fp, plaintext_size
HEADER_LEN = HEADER_STRUCT.size


def _fingerprint(pub: RSAPublicKey) -> bytes:
    k = (pub.n.bit_length() + 7) // 8
    n_bytes = pub.n.to_bytes(k, "big")
    e_bytes = pub.e.to_bytes(max(1, (pub.e.bit_length() + 7) // 8), "big")
    h = hashlib.sha256()
    h.update(b"RSA-FP")
    h.update(n_bytes)
    h.update(len(e_bytes).to_bytes(2, "big"))
    h.update(e_bytes)
    return h.digest()


def _write_header(out_path: str, pub: RSAPublicKey, plaintext_size: int) -> None:
    k = (pub.n.bit_length() + 7) // 8
    fp = _fingerprint(pub)
    header = HEADER_STRUCT.pack(MAGIC, VERSION, 0, k, fp, plaintext_size)
    with open(out_path, "wb") as fo:
        fo.write(header)


def _read_header(f) -> Tuple[int, bytes, int]:
    raw = f.read(HEADER_LEN)
    if len(raw) != HEADER_LEN:
        raise ValueError("Invalid/truncated header")
    magic, ver, flags, k, fp, psize = HEADER_STRUCT.unpack(raw)
    if magic != MAGIC:
        raise ValueError("Bad magic")
    if ver != VERSION:
        raise ValueError(f"Unsupported version: {ver}")
    return k, fp, psize


def _encode_plain_block(data: bytes, k: int) -> int:
    max_plain = k - 2
    if len(data) > max_plain:
        raise ValueError("Plain block too large")
    payload = bytes([len(data)]) + data
    payload = payload.ljust(k - 1, b"\x00")
    return int.from_bytes(payload, "big")


def _decode_plain_block(m: int, k: int) -> bytes:
    raw = m.to_bytes(k - 1, "big")
    L = raw[0]
    return raw[1:1 + L]


def _encrypt_block(data: bytes, pub: RSAPublicKey) -> bytes:
    k = (pub.n.bit_length() + 7) // 8
    m = _encode_plain_block(data, k)
    c = RSAService.encrypt_int(m, pub)
    return c.to_bytes(k, "big")


def _decrypt_block(block: bytes, priv: RSAPrivateKey) -> bytes:
    k = (priv.n.bit_length() + 7) // 8
    if len(block) != k:
        raise ValueError("Bad ciphertext block length")
    c = int.from_bytes(block, "big")
    m = RSAService.decrypt_int(c, priv)
    return _decode_plain_block(m, k)


@dataclass
class _Job:
    index: int
    blocks: List[bytes]


def _encrypt_job(job: _Job, pub: RSAPublicKey) -> Tuple[int, bytes]:
    out = bytearray()
    for b in job.blocks:
        out += _encrypt_block(b, pub)
    return job.index, bytes(out)


def _decrypt_job(job: _Job, priv: RSAPrivateKey) -> Tuple[int, bytes]:
    out = bytearray()
    for cb in job.blocks:
        out += _decrypt_block(cb, priv)
    return job.index, bytes(out)


async def encrypt_file(pub: RSAPublicKey, in_path: str, out_path: str, threads: int = 8, blocks_per_job: int = 256):
    k = (pub.n.bit_length() + 7) // 8
    max_plain = k - 2

    # 1) пишем header ДО запуска pipeline
    def _get_size():
        with open(in_path, "rb") as f:
            f.seek(0, 2)
            return f.tell()

    size = await asyncio.to_thread(_get_size)
    await asyncio.to_thread(_write_header, out_path, pub, size)

    loop = asyncio.get_running_loop()
    ex = ThreadPoolExecutor(max_workers=threads)
    in_q: asyncio.Queue[Optional[_Job]] = asyncio.Queue(maxsize=threads * 4)
    out_q: asyncio.Queue[Tuple[int, bytes]] = asyncio.Queue(maxsize=threads * 4)

    async def reader():
        idx = 0
        blocks: List[bytes] = []
        with open(in_path, "rb") as f:
            while True:
                chunk = await asyncio.to_thread(f.read, 1 << 20)
                if not chunk:
                    break
                pos = 0
                while pos < len(chunk):
                    take = min(max_plain, len(chunk) - pos)
                    blocks.append(chunk[pos:pos + take])
                    pos += take
                    if len(blocks) >= blocks_per_job:
                        await in_q.put(_Job(idx, blocks))
                        idx += 1
                        blocks = []
            if blocks:
                await in_q.put(_Job(idx, blocks))
        await in_q.put(None)

    async def dispatcher():
        tasks = []

        async def run_one(job: _Job):
            res = await loop.run_in_executor(ex, _encrypt_job, job, pub)
            await out_q.put(res)

        while True:
            job = await in_q.get()
            if job is None:
                break
            tasks.append(asyncio.create_task(run_one(job)))

        if tasks:
            await asyncio.gather(*tasks)
        await out_q.put((-1, b""))

    async def writer():
        next_idx = 0
        pending: Dict[int, bytes] = {}
        with open(out_path, "ab") as fo:
            while True:
                idx, data = await out_q.get()
                if idx == -1:
                    break
                pending[idx] = data
                while next_idx in pending:
                    await asyncio.to_thread(fo.write, pending.pop(next_idx))
                    next_idx += 1

    try:
        await asyncio.gather(reader(), dispatcher(), writer())
    finally:
        ex.shutdown(wait=True)


async def decrypt_file(priv: RSAPrivateKey, in_path: str, out_path: str, threads: int = 8, blocks_per_job: int = 256):
    k_expected = (priv.n.bit_length() + 7) // 8

    header_ready = asyncio.Event()
    header_plaintext_size: int | None = None

    loop = asyncio.get_running_loop()
    ex = ThreadPoolExecutor(max_workers=threads)
    in_q: asyncio.Queue[Optional[_Job]] = asyncio.Queue(maxsize=threads * 4)
    out_q: asyncio.Queue[Tuple[int, bytes]] = asyncio.Queue(maxsize=threads * 4)

    async def reader():
        nonlocal header_plaintext_size
        with open(in_path, "rb") as f:
            k, fp, psize = await asyncio.to_thread(_read_header, f)
            if k != k_expected:
                raise ValueError("Key modulus size mismatch")
            pub = RSAPublicKey(n=priv.n, e=priv.e)
            if fp != _fingerprint(pub):
                raise ValueError("Fingerprint mismatch (wrong key)")

            header_plaintext_size = psize
            header_ready.set()

            idx = 0
            blocks: List[bytes] = []
            carry = b""
            while True:
                chunk = await asyncio.to_thread(f.read, 1 << 20)
                if not chunk:
                    break
                buf = carry + chunk
                full = (len(buf) // k) * k
                body, carry = buf[:full], buf[full:]
                for pos in range(0, len(body), k):
                    blocks.append(body[pos:pos + k])
                    if len(blocks) >= blocks_per_job:
                        await in_q.put(_Job(idx, blocks))
                        idx += 1
                        blocks = []
            if carry:
                raise ValueError("Truncated ciphertext")
            if blocks:
                await in_q.put(_Job(idx, blocks))
        await in_q.put(None)

    async def dispatcher():
        tasks = []

        async def run_one(job: _Job):
            res = await loop.run_in_executor(ex, _decrypt_job, job, priv)
            await out_q.put(res)

        while True:
            job = await in_q.get()
            if job is None:
                break
            tasks.append(asyncio.create_task(run_one(job)))

        if tasks:
            await asyncio.gather(*tasks)
        await out_q.put((-1, b""))

    async def writer():
        await header_ready.wait()
        psize = header_plaintext_size
        if psize is None:
            raise RuntimeError("Internal header error")

        next_idx = 0
        pending: Dict[int, bytes] = {}
        written = 0
        with open(out_path, "wb") as fo:
            while True:
                idx, data = await out_q.get()
                if idx == -1:
                    break
                pending[idx] = data
                while next_idx in pending:
                    chunk = pending.pop(next_idx)
                    remain = psize - written
                    if remain < 0:
                        raise ValueError("Output exceeds expected size")
                    if len(chunk) > remain:
                        chunk = chunk[:remain]
                    if chunk:
                        await asyncio.to_thread(fo.write, chunk)
                        written += len(chunk)
                    next_idx += 1

        if written != psize:
            raise ValueError("Decrypted size mismatch")

    try:
        await asyncio.gather(reader(), dispatcher(), writer())
    finally:
        ex.shutdown(wait=True)
