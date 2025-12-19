# file_crypto.py
from __future__ import annotations
import asyncio
import struct
from dataclasses import dataclass
from typing import Optional, Literal, Tuple
from concurrent.futures import ThreadPoolExecutor
import secrets

from rijndael_core import Rijndael
from modes import encrypt_bytes, decrypt_bytes, ModeName
from padding import PaddingName

MAGIC = b"RJD1"
VERSION = 1

_mode_ids = {"ecb": 1, "cbc": 2, "pcbc": 3, "cfb": 4, "ofb": 5, "ctr": 6, "rd": 7}
_id_modes = {v: k for k, v in _mode_ids.items()}
_pad_ids = {"zeros": 1, "x923": 2, "pkcs7": 3, "iso10126": 4}
_id_pads = {v: k for k, v in _pad_ids.items()}

@dataclass
class FileCryptoParams:
    mode: ModeName
    padding: Optional[PaddingName]
    block_bits: int
    poly: int
    iv: bytes

def _pack_header(params: FileCryptoParams, key_len: int, orig_len: int) -> bytes:
    # MAGIC(4) VER(1) mode(1) pad(1) block_bits(1) key_bits(1) poly(2) iv_len(2) orig_len(8) iv
    pad_id = 0 if params.padding is None else _pad_ids[params.padding]
    header = struct.pack(
        ">4sBBBBBH HQ".replace(" ", ""),
        MAGIC,
        VERSION,
        _mode_ids[params.mode],
        pad_id,
        params.block_bits,
        key_len * 8,
        params.poly & 0xFFFF,
        len(params.iv),
        orig_len,
    )
    return header + params.iv

def _unpack_header(f) -> Tuple[FileCryptoParams, int, int]:
    fixed = f.read(4 + 1 + 1 + 1 + 1 + 1 + 2 + 2 + 8)
    if len(fixed) != 21:
        raise ValueError("bad file header")
    magic, ver, mode_id, pad_id, block_bits, key_bits, poly, iv_len, orig_len = struct.unpack(">4sBBBBBH HQ".replace(" ", ""), fixed)
    if magic != MAGIC or ver != VERSION:
        raise ValueError("bad magic/version")
    mode = _id_modes.get(mode_id)
    if mode is None:
        raise ValueError("unknown mode in header")
    padding = None if pad_id == 0 else _id_pads.get(pad_id)
    if pad_id != 0 and padding is None:
        raise ValueError("unknown padding in header")
    iv = f.read(iv_len)
    if len(iv) != iv_len:
        raise ValueError("bad iv in header")
    return FileCryptoParams(mode=mode, padding=padding, block_bits=block_bits, poly=poly, iv=iv), key_bits // 8, orig_len

def encrypt_file_sync(
    in_path: str,
    out_path: str,
    key: bytes,
    mode: ModeName,
    padding: Optional[PaddingName] = "pkcs7",
    block_bits: int = 128,
    poly: int = 0x11B,
    iv: Optional[bytes] = None,
    workers: int = 4,
    chunk_size: int = 1024 * 1024,
) -> None:
    cipher = Rijndael(key=key, block_bits=block_bits, poly=poly)
    bs = cipher.block_size

    if mode == "ecb":
        iv_used = b""
    else:
        iv_used = iv if iv is not None else secrets.token_bytes(bs)
        if len(iv_used) != bs:
            raise ValueError("IV length mismatch")

    with open(in_path, "rb") as fi, open(out_path, "wb") as fo:
        # Determine original length
        fi.seek(0, 2)
        orig_len = fi.tell()
        fi.seek(0)
        def _inc_counter_local(block: bytes, add: int, mod_bits: int) -> bytes:
            m = 1 << mod_bits
            x = int.from_bytes(block, "big")
            x = (x + add) % m
            return x.to_bytes(len(block), "big")
        params = FileCryptoParams(mode=mode, padding=padding, block_bits=block_bits, poly=poly, iv=iv_used)
        fo.write(_pack_header(params, key_len=len(key), orig_len=orig_len))
        # --- FAST PATH: CTR streaming (no padding, supports any file size) ---
        if mode == "ctr":
            ctr = iv_used
            while True:
                chunk = fi.read(chunk_size)
                if not chunk:
                    break

                out = bytearray()
                # process chunk by blocks, last block may be partial
                for off in range(0, len(chunk), bs):
                    part = chunk[off:off + bs]
                    ks = cipher.encrypt_block(ctr)
                    out.extend(bytes(p ^ k for p, k in zip(part, ks[:len(part)])))
                    ctr = _inc_counter_local(ctr, 1, cipher.block_bits)

                fo.write(out)
            return

        # For simplicity + correctness: stream processing.
        # Parallelize only for ECB/CTR/RD per-block.
        executor = ThreadPoolExecutor(max_workers=workers) if workers and workers > 1 else None



        def write_blocks(ct: bytes):
            fo.write(ct)

        if mode in ("ecb", "ctr", "rd"):
            # buffer -> blocks
            buf = b""
            block_index = 0
            while True:
                chunk = fi.read(chunk_size)
                if not chunk:
                    break
                buf += chunk
                # keep remainder for padding/partial handling
                if mode == "ctr":
                    # stream: can output full+partial right away
                    ct, _ = encrypt_bytes(cipher, buf, mode="ctr", padding=None, iv=iv_used if block_index == 0 else None)
                    # BUT encrypt_bytes expects iv always; for streaming we handle manually below for file to keep state
                    # -> use our own CTR streaming:
                    break
                full_len = (len(buf) // bs) * bs
                take = buf[:full_len]
                buf = buf[full_len:]

                blocks = [take[i:i+bs] for i in range(0, len(take), bs)]
                if mode == "ecb":
                    if executor:
                        enc = list(executor.map(cipher.encrypt_block, blocks))
                    else:
                        enc = [cipher.encrypt_block(b) for b in blocks]
                    write_blocks(b"".join(enc))
                elif mode == "rd":
                    # RD needs tweak per block, independent => parallelizable
                    delta_len = min(8, bs // 2)
                    delta = int.from_bytes(iv_used[-delta_len:], "big") or 1
                    def enc_one(args):
                        bi, b = args
                        # tweak = iv + bi*delta
                        m = 1 << block_bits
                        tweak = (int.from_bytes(iv_used, "big") + (bi * delta)) % m
                        tbytes = tweak.to_bytes(bs, "big")
                        return cipher.encrypt_block(bytes(x ^ y for x, y in zip(b, tbytes)))
                    it = list(enumerate(blocks, start=block_index))
                    if executor:
                        enc = list(executor.map(enc_one, it))
                    else:
                        enc = [enc_one(x) for x in it]
                    block_index += len(blocks)
                    write_blocks(b"".join(enc))

            # finalize remaining (buf) for ECB/RD with padding; for CTR we handle separately below
            if mode in ("ecb", "rd"):
                pt_final = buf
                if padding is None:
                    raise ValueError("ECB/RD require padding in this file container")
                pt_final = __import__("padding").pad(pt_final, bs, padding)
                blocks = [pt_final[i:i+bs] for i in range(0, len(pt_final), bs)]
                if mode == "ecb":
                    enc = list(executor.map(cipher.encrypt_block, blocks)) if executor else [cipher.encrypt_block(b) for b in blocks]
                    write_blocks(b"".join(enc))
                else:
                    delta_len = min(8, bs // 2)
                    delta = int.from_bytes(iv_used[-delta_len:], "big") or 1
                    def enc_one(args):
                        bi, b = args
                        m = 1 << block_bits
                        tweak = (int.from_bytes(iv_used, "big") + (bi * delta)) % m
                        tbytes = tweak.to_bytes(bs, "big")
                        return cipher.encrypt_block(bytes(x ^ y for x, y in zip(b, tbytes)))
                    it = list(enumerate(blocks, start=block_index))
                    enc = list(executor.map(enc_one, it)) if executor else [enc_one(x) for x in it]
                    write_blocks(b"".join(enc))

            if executor:
                executor.shutdown(wait=True)
            return

        # Stream modes / dependent modes: use encrypt_bytes on full file in chunks safely
        # We'll do sequential streaming for correctness.
        fi.seek(0)
        data = fi.read()
        ct, iv2 = encrypt_bytes(cipher, data, mode=mode, padding=padding, iv=iv_used if mode != "ecb" else None)
        fo.write(ct)

def decrypt_file_sync(in_path: str, out_path: str, key: bytes, workers: int = 4) -> None:
    with open(in_path, "rb") as fi:
        params, key_len, orig_len = _unpack_header(fi)
        if key_len != len(key):
            raise ValueError("Key length mismatch (header vs provided key)")
        cipher = Rijndael(key=key, block_bits=params.block_bits, poly=params.poly)
        ct = fi.read()

    pt = decrypt_bytes(cipher, ct, mode=params.mode, padding=params.padding, iv=params.iv if params.mode != "ecb" else None)
    # restore exact length (makes zeros padding safe)
    pt = pt[:orig_len]

    with open(out_path, "wb") as fo:
        fo.write(pt)

async def encrypt_file(
    in_path: str,
    out_path: str,
    key: bytes,
    mode: ModeName,
    padding: Optional[PaddingName] = "pkcs7",
    block_bits: int = 128,
    poly: int = 0x11B,
    iv: Optional[bytes] = None,
    workers: int = 4,
) -> None:
    await asyncio.to_thread(
        encrypt_file_sync,
        in_path, out_path, key, mode, padding, block_bits, poly, iv, workers
    )

async def decrypt_file(in_path: str, out_path: str, key: bytes, workers: int = 4) -> None:
    await asyncio.to_thread(decrypt_file_sync, in_path, out_path, key, workers)
