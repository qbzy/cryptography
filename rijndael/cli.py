import argparse
from file_crypto import encrypt_file_sync, decrypt_file_sync

def main():
    p = argparse.ArgumentParser("rijndael-cli")
    sub = p.add_subparsers(dest="cmd", required=True)

    enc = sub.add_parser("enc")
    enc.add_argument("-i", "--in", dest="inp", required=True)
    enc.add_argument("-o", "--out", dest="out", required=True)
    enc.add_argument("-k", "--keyhex", required=True, help="key hex (32/48/64 hex chars)")
    enc.add_argument("--mode", required=True, choices=["ecb","cbc","pcbc","cfb","ofb","ctr","rd"])
    enc.add_argument("--padding", default="pkcs7", choices=["zeros","x923","pkcs7","iso10126","none"])
    enc.add_argument("--blockbits", type=int, default=128, choices=[128,192,256])
    enc.add_argument("--poly", type=lambda x: int(x, 0), default=0x11B, help="e.g. 0x11B")
    enc.add_argument("--workers", type=int, default=4)

    dec = sub.add_parser("dec")
    dec.add_argument("-i", "--in", dest="inp", required=True)
    dec.add_argument("-o", "--out", dest="out", required=True)
    dec.add_argument("-k", "--keyhex", required=True)
    dec.add_argument("--workers", type=int, default=4)

    args = p.parse_args()
    key = bytes.fromhex(args.keyhex)

    if args.cmd == "enc":
        padding = None if args.padding == "none" else args.padding
        encrypt_file_sync(
            in_path=args.inp, out_path=args.out,
            key=key, mode=args.mode, padding=padding,
            block_bits=args.blockbits, poly=args.poly,
            workers=args.workers
        )
    else:
        decrypt_file_sync(args.inp, args.out, key=key, workers=args.workers)

if __name__ == "__main__":
    main()
