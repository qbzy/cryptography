# rsa_keygen.py
from __future__ import annotations

import json
from typing import Dict

from rsa_core import RSAPublicKey, RSAPrivateKey


def save_json(path: str, obj: Dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True)


def load_json(path: str) -> Dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def public_to_dict(pub: RSAPublicKey, bits: int) -> Dict:
    return {"bits": bits, "n": pub.n, "e": pub.e}


def private_to_dict(priv: RSAPrivateKey, bits: int) -> Dict:
    return {"bits": bits, "n": priv.n, "e": priv.e, "d": priv.d, "p": priv.p, "q": priv.q}


def load_public_key(path: str) -> RSAPublicKey:
    d = load_json(path)
    return RSAPublicKey(n=int(d["n"]), e=int(d["e"]))


def load_private_key(path: str) -> RSAPrivateKey:
    d = load_json(path)
    return RSAPrivateKey(
        n=int(d["n"]),
        e=int(d["e"]),
        d=int(d["d"]),
        p=int(d["p"]),
        q=int(d["q"]),
    )
