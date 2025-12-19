# cli.py
from __future__ import annotations

import argparse
import asyncio

from rsa_core import RSAService
from rsa_keygen import save_json, public_to_dict, private_to_dict, load_public_key, load_private_key
from rsa_file_crypto import encrypt_file, decrypt_file
from wiener_attack import WienerAttackService


def cmd_gen_keys(args):
    svc = RSAService(
        prime_test_type=RSAService.PrimeTestType(args.prime_test),
        min_prob=args.min_prob,
        bits=args.bits,
        e=args.e,
    )
    priv, pub = svc.generate_keypair()
    save_json(args.out, private_to_dict(priv, args.bits))
    save_json(args.pub, public_to_dict(pub, args.bits))
    print(f"Private key saved: {args.out}")
    print(f"Public  key saved: {args.pub}")
    return 0


def cmd_encrypt(args):
    pub = load_public_key(args.pub)
    asyncio.run(encrypt_file(pub, args.infile, args.outfile, threads=args.threads, blocks_per_job=args.blocks_per_job))
    print(f"Encrypted to: {args.outfile}")
    return 0


def cmd_decrypt(args):
    priv = load_private_key(args.priv)
    asyncio.run(decrypt_file(priv, args.infile, args.outfile, threads=args.threads, blocks_per_job=args.blocks_per_job))
    print(f"Decrypted to: {args.outfile}")
    return 0


def cmd_wiener(args):
    n = int(args.n, 0)
    e = int(args.e, 0)
    res = WienerAttackService.attack(n, e)
    if res is None:
        print("Wiener: not vulnerable (d not found)")
        return 1
    print("Wiener: VULNERABLE")
    print(f"d   = {res.d}")
    print(f"phi = {res.phi}")
    print(f"convergents computed: {len(res.convergents)}")
    return 0


def build_parser():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("gen-keys")
    g.add_argument("--bits", type=int, default=2048)
    g.add_argument("--e", type=int, default=65537)
    g.add_argument("--min-prob", type=float, default=0.999999)
    g.add_argument("--prime-test", choices=[t.value for t in RSAService.PrimeTestType], default="miller_rabin")
    g.add_argument("--out", required=True)
    g.add_argument("--pub", required=True)
    g.set_defaults(func=cmd_gen_keys)

    enc = sub.add_parser("encrypt")
    enc.add_argument("--pub", required=True)
    enc.add_argument("--in", dest="infile", required=True)
    enc.add_argument("--out", dest="outfile", required=True)
    enc.add_argument("--threads", type=int, default=8)
    enc.add_argument("--blocks-per-job", type=int, default=256)
    enc.set_defaults(func=cmd_encrypt)

    dec = sub.add_parser("decrypt")
    dec.add_argument("--priv", required=True)
    dec.add_argument("--in", dest="infile", required=True)
    dec.add_argument("--out", dest="outfile", required=True)
    dec.add_argument("--threads", type=int, default=8)
    dec.add_argument("--blocks-per-job", type=int, default=256)
    dec.set_defaults(func=cmd_decrypt)

    w = sub.add_parser("wiener")
    w.add_argument("--n", required=True, help="decimal or 0x...")
    w.add_argument("--e", required=True, help="decimal or 0x...")
    w.set_defaults(func=cmd_wiener)

    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
