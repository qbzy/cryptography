# rsa_file_crypto.py
"""
Потоковое шифрование/дешифрование файлов RSA (raw) с:
- async чтением/записью через asyncio.to_thread
- параллельной обработкой (ThreadPoolExecutor)
- сохранением порядка блоков

Формат файла (RSA File v1):
Header (фиксированная длина 48 байт):
- magic: 4 bytes  b'RSF1'
- version: 1 byte  0x01
- flags: 1 byte    0x00
- k: 2 bytes (uint16, big-endian) - длина модуля в байтах
- fingerprint: 32 bytes sha256("RSA-FP" || n_bytes(k) || len(e_bytes)(2) || e_bytes)
- plaintext_size: 8 bytes uint64 big-endian (исходный размер в байтах)

Body:
- ciphertext blocks, каждый ровно k байт

Plaintext block encoding (до RSA):
- data chunk size <= (k-2)
- encoded length = (k-1) bytes: [len:1][data][zeros padding]
"""

from __future__ import annotations

import asyncio
import hashlib
import struct
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from rsa_core import RSAPublicKey, RSAPrivateKey, encrypt_block, decrypt_block


MAGIC = b"RSF1"
VERSION = 1
HEADER_STRUCT = struct.Struct(">4sBBH32sQ")  # magic, ver, flags, k, fp, plaintext_size
HEADER_LEN = HEADER_STRUCT.size  # 48


def _fingerprint(pub: RSAPublicKey) -> bytes:
    k = pub.k
    n_bytes = pub.n.to_bytes(k, "big")
    e_bytes = pub.e.to_bytes(max(1, (pub.e.bit_length() + 7) // 8), "big")
    h = hashlib.sha256()
    h.update(b"RSA-FP")
    h.update(n_bytes)
    h.update(len(e_bytes).to_bytes(2, "big"))
    h.update(e_bytes)
    return h.digest()


def _write_header(f, pub: RSAPublicKey, plaintext_size: int) -> None:
    fp = _fingerprint(pub)
    header = HEADER_STRUCT.pack(MAGIC, VERSION, 0, pub.k, fp, plaintext_size)
    f.write(header)


def _read_header(f) -> Tuple[int, bytes, int]:
    raw = f.read(HEADER_LEN)
    if len(raw) != HEADER_LEN:
        raise ValueError("Invalid or truncated RSA file (header too short)")
    magic, ver, flags, k, fp, psize = HEADER_STRUCT.unpack(raw)
    if magic != MAGIC:
        raise ValueError("Not an RSF1 file (bad magic)")
    if ver != VERSION:
        raise ValueError(f"Unsupported version: {ver}")
    return k, fp, psize


@dataclass
class _Job:
    index: int
    blocks: list[bytes]  # for encrypt: plaintext blocks; for decrypt: ciphertext blocks


def _encrypt_job(job: _Job, pub: RSAPublicKey) -> Tuple[int, bytes]:
    out = bytearray()
    for b in job.blocks:
        out += encrypt_block(b, pub)
    return job.index, bytes(out)


def _decrypt_job(job: _Job, priv: RSAPrivateKey) -> Tuple[int, bytes]:
    out = bytearray()
    for cb in job.blocks:
        out += decrypt_block(cb, priv)
    return job.index, bytes(out)


async def _async_encrypt_file(pub: RSAPublicKey, in_path: str, out_path: str,
                             threads: int = 8,
                             blocks_per_job: int = 256,
                             io_chunk_bytes: int = 1 << 20) -> None:
    """
    Шифрование файла потоково.
    blocks_per_job — сколько plaintext-блоков агрегировать в одну задачу.
    io_chunk_bytes — сколько читать за один async read (потом разбиваем на блоки).
    """
    max_plain = pub.max_plain_block
    if blocks_per_job <= 0:
        raise ValueError("blocks_per_job must be > 0")

    loop = asyncio.get_running_loop()
    executor = ThreadPoolExecutor(max_workers=threads)

    in_q: asyncio.Queue[Optional[_Job]] = asyncio.Queue(maxsize=threads * 4)
    out_q: asyncio.Queue[Tuple[int, bytes]] = asyncio.Queue(maxsize=threads * 4)

    sem = asyncio.Semaphore(threads * 2)  # ограничим in-flight задач

    async def reader():
        try:
            with open(in_path, "rb") as f:
                # узнаем размер входного файла
                f.seek(0, 2)
                size = f.tell()
                f.seek(0)

                # откроем выход и пишем header до конвейера
                with open(out_path, "wb") as fo:
                    await asyncio.to_thread(_write_header, fo, pub, size)
                    # дальше writer будет писать в этот же file handle? Нельзя из разных корутин.
                    # Поэтому writer сам откроет файл в append-режиме и пропустит header_len.
            # reader не держит открытым out файл
        except Exception:
            # если что-то упало на раннем этапе — пусть дальше всплывёт
            raise

        # второй проход: читаем реально данные (без удержания out файла)
        idx = 0
        carry = b""
        blocks: list[bytes] = []

        with open(in_path, "rb") as f:
            while True:
                chunk = await asyncio.to_thread(f.read, io_chunk_bytes)
                if not chunk:
                    break
                buf = carry + chunk
                # режем на plaintext-блоки длиной <= max_plain
                pos = 0
                while pos < len(buf):
                    take = min(max_plain, len(buf) - pos)
                    blocks.append(buf[pos:pos + take])
                    pos += take
                    if len(blocks) >= blocks_per_job:
                        await in_q.put(_Job(idx, blocks))
                        idx += 1
                        blocks = []
                carry = b""
            # в конце chunk-цикла carry всегда пуст (мы берём все байты),
            # но оставим логику на случай изменения
            if carry:
                blocks.append(carry)
            if blocks:
                await in_q.put(_Job(idx, blocks))
                idx += 1

        # сигнал окончания
        await in_q.put(None)

    async def dispatcher():
        tasks = []

        async def run_one(job: _Job):
            async with sem:
                res = await loop.run_in_executor(executor, _encrypt_job, job, pub)
                await out_q.put(res)

        while True:
            job = await in_q.get()
            if job is None:
                break
            tasks.append(asyncio.create_task(run_one(job)))

        if tasks:
            await asyncio.gather(*tasks)

        # сигнал окончания writer: index=-1
        await out_q.put((-1, b""))

    async def writer():
        next_idx = 0
        pending: Dict[int, bytes] = {}

        with open(out_path, "r+b") as fo:
            # пропускаем header
            fo.seek(HEADER_LEN)

            while True:
                idx, data = await out_q.get()
                if idx == -1:
                    break
                pending[idx] = data

                while next_idx in pending:
                    chunk = pending.pop(next_idx)
                    await asyncio.to_thread(fo.write, chunk)
                    next_idx += 1

    try:
        await asyncio.gather(reader(), dispatcher(), writer())
    finally:
        executor.shutdown(wait=True)


async def _async_decrypt_file(priv: RSAPrivateKey, in_path: str, out_path: str,
                             threads: int = 8,
                             blocks_per_job: int = 256,
                             io_chunk_bytes: int = 1 << 20) -> None:
    """
    Дешифрование файла потоково.
    Читаем ciphertext блоками по k байт.
    """
    k_expected = priv.k

    loop = asyncio.get_running_loop()
    executor = ThreadPoolExecutor(max_workers=threads)

    in_q: asyncio.Queue[Optional[_Job]] = asyncio.Queue(maxsize=threads * 4)
    out_q: asyncio.Queue[Tuple[int, bytes]] = asyncio.Queue(maxsize=threads * 4)

    sem = asyncio.Semaphore(threads * 2)

    header_ready = asyncio.Event()
    header_plaintext_size: int | None = None

    async def reader():
        with open(in_path, "rb") as f:

            k, fp, plaintext_size = await asyncio.to_thread(_read_header, f)

            if k != k_expected:
                raise ValueError("Key modulus size does not match file header")

            pub = RSAPublicKey(n=priv.n, e=priv.e)
            if fp != _fingerprint(pub):
                raise ValueError("Key fingerprint mismatch (wrong key for this file)")

            nonlocal header_plaintext_size
            header_plaintext_size = plaintext_size
            header_ready.set()

            if k != k_expected:
                raise ValueError("Key modulus size does not match file header")

            # проверка fingerprint
            pub = RSAPublicKey(n=priv.n, e=priv.e)
            if fp != _fingerprint(pub):
                raise ValueError("Key fingerprint mismatch (wrong key for this file)")

            # теперь читаем тело: кратно k
            idx = 0
            carry = b""
            blocks: list[bytes] = []

            while True:
                chunk = await asyncio.to_thread(f.read, io_chunk_bytes)
                if not chunk:
                    break
                buf = carry + chunk
                # берём только полные k-блоки, остаток в carry
                full = (len(buf) // k) * k
                body, carry = buf[:full], buf[full:]
                for pos in range(0, len(body), k):
                    blocks.append(body[pos:pos + k])
                    if len(blocks) >= blocks_per_job:
                        await in_q.put(_Job(idx, blocks))
                        idx += 1
                        blocks = []

            if carry:
                raise ValueError("Truncated ciphertext: leftover bytes not forming a full block")
            if blocks:
                await in_q.put(_Job(idx, blocks))
                idx += 1

            await in_q.put(None)

        # plaintext_size используется на writer стадии (через замыкание)
        reader.plaintext_size = plaintext_size  # type: ignore[attr-defined]

    async def dispatcher():
        tasks = []

        async def run_one(job: _Job):
            async with sem:
                res = await loop.run_in_executor(executor, _decrypt_job, job, priv)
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
        plaintext_size = header_plaintext_size
        if plaintext_size is None:
            raise RuntimeError("Internal error: plaintext_size not set")

        next_idx = 0
        pending: Dict[int, bytes] = {}
        written = 0

        # # получим plaintext_size из reader
        # plaintext_size = getattr(reader, "plaintext_size")  # type: ignore[name-defined]

        with open(out_path, "wb") as fo:
            while True:
                idx, data = await out_q.get()
                if idx == -1:
                    break
                pending[idx] = data

                while next_idx in pending:
                    chunk = pending.pop(next_idx)

                    # На последнем чанке можем превысить plaintext_size только если файл/ключ битый.
                    # Но формат с длинами блоков должен идеально восстановить исходный поток.
                    remain = plaintext_size - written
                    if remain < 0:
                        raise ValueError("Decrypted output exceeds expected plaintext size")

                    if len(chunk) > remain:
                        # если осталось меньше — пишем только остаток (на всякий случай)
                        chunk = chunk[:remain]

                    if chunk:
                        await asyncio.to_thread(fo.write, chunk)
                        written += len(chunk)

                    next_idx += 1

        if written != plaintext_size:
            raise ValueError("Decrypted size mismatch (file corrupted or wrong key)")

    try:
        await asyncio.gather(reader(), dispatcher(), writer())
    finally:
        executor.shutdown(wait=True)


def encrypt_file(pub: RSAPublicKey, in_path: str, out_path: str,
                 threads: int = 8,
                 blocks_per_job: int = 256) -> None:
    asyncio.run(_async_encrypt_file(pub, in_path, out_path, threads=threads, blocks_per_job=blocks_per_job))


def decrypt_file(priv: RSAPrivateKey, in_path: str, out_path: str,
                 threads: int = 8,
                 blocks_per_job: int = 256) -> None:
    asyncio.run(_async_decrypt_file(priv, in_path, out_path, threads=threads, blocks_per_job=blocks_per_job))
