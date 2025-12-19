# cli.py
"""
CLI интерфейс:

gen-keys --bits 2048 --out private.json --pub public.json
encrypt --pub public.json --in file.bin --out file.bin.rsa --threads 8
decrypt --priv private.json --in file.bin.rsa --out file.bin --threads 8
wiener --n <...> --e <...>

Запуск:
  cd rsa_project
  python cli.py gen-keys ...
"""

from __future__ import annotations

import argparse
import sys

from rsa_keygen import generate_keypair, save_json, load_public_key, load_private_key
from rsa_file_crypto import encrypt_file, decrypt_file
from wiener_attack import wiener_attack


def _parse_int(s: str) -> int:
    # int(x,0) поддерживает 0x..., 0b..., 0o..., либо decimal
    return int(s, 0)


def cmd_gen_keys(args: argparse.Namespace) -> int:
    priv, pub = generate_keypair(bits=args.bits, e=args.e)
    save_json(args.out, priv)
    save_json(args.pub, pub)
    print(f"Private key saved to: {args.out}")
    print(f"Public  key saved to: {args.pub}")
    return 0


def cmd_encrypt(args: argparse.Namespace) -> int:
    pub = load_public_key(args.pub)
    encrypt_file(pub, args.infile, args.outfile, threads=args.threads, blocks_per_job=args.blocks_per_job)
    print(f"Encrypted to: {args.outfile}")
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    priv = load_private_key(args.priv)
    decrypt_file(priv, args.infile, args.outfile, threads=args.threads, blocks_per_job=args.blocks_per_job)
    print(f"Decrypted to: {args.outfile}")
    return 0


def cmd_wiener(args: argparse.Namespace) -> int:
    n = _parse_int(args.n)
    e = _parse_int(args.e)
    d = wiener_attack(n, e)
    if d is None:
        print("Wiener attack: d not found (likely not vulnerable to Wiener)")
        return 1
    print("Wiener attack: FOUND d")
    print(f"d = {d}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rsa_project", description="Educational RSA implementation (stdlib-only).")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("gen-keys", help="Generate RSA keypair")
    g.add_argument("--bits", type=int, default=2048, help="Modulus size in bits (default: 2048)")
    g.add_argument("--e", type=int, default=65537, help="Public exponent (default: 65537)")
    g.add_argument("--out", required=True, help="Private key JSON output path")
    g.add_argument("--pub", required=True, help="Public key JSON output path")
    g.set_defaults(func=cmd_gen_keys)

    enc = sub.add_parser("encrypt", help="Encrypt file with public key")
    enc.add_argument("--pub", required=True, help="Public key JSON")
    enc.add_argument("--in", dest="infile", required=True, help="Input file")
    enc.add_argument("--out", dest="outfile", required=True, help="Output file")
    enc.add_argument("--threads", type=int, default=8, help="Worker threads")
    enc.add_argument("--blocks-per-job", type=int, default=256, help="Batch size (blocks per worker job)")
    enc.set_defaults(func=cmd_encrypt)

    dec = sub.add_parser("decrypt", help="Decrypt file with private key")
    dec.add_argument("--priv", required=True, help="Private key JSON")
    dec.add_argument("--in", dest="infile", required=True, help="Input file")
    dec.add_argument("--out", dest="outfile", required=True, help="Output file")
    dec.add_argument("--threads", type=int, default=8, help="Worker threads")
    dec.add_argument("--blocks-per-job", type=int, default=256, help="Batch size (blocks per worker job)")
    dec.set_defaults(func=cmd_decrypt)

    w = sub.add_parser("wiener", help="Try Wiener attack on (n,e)")
    w.add_argument("--n", required=True, help="Modulus n (decimal or 0x...)")
    w.add_argument("--e", required=True, help="Public exponent e (decimal or 0x...)")
    w.set_defaults(func=cmd_wiener)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
