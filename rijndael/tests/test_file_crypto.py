import unittest
import os
import tempfile

from file_crypto import encrypt_file_sync, decrypt_file_sync

class TestFileCrypto(unittest.TestCase):
    def test_file_roundtrip_multiple_modes(self):
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        data = os.urandom(200_000)  # любой бинарник

        with tempfile.TemporaryDirectory() as td:
            inp = os.path.join(td, "in.bin")
            enc = os.path.join(td, "in.bin.rjd")
            dec = os.path.join(td, "in.bin.dec")

            with open(inp, "wb") as f:
                f.write(data)

            # Проверяем несколько режимов (чтобы не было слишком долго)
            cases = [
                ("cbc", "pkcs7"),
                ("pcbc", "x923"),
                ("ctr", None),
                ("ofb", None),
                ("cfb", None),
                ("rd", "pkcs7"),
            ]

            for mode, padding in cases:
                encrypt_file_sync(
                    in_path=inp, out_path=enc,
                    key=key, mode=mode, padding=padding,
                    block_bits=128, poly=0x11B,
                    workers=4
                )
                decrypt_file_sync(enc, dec, key=key, workers=4)
                with open(dec, "rb") as f:
                    got = f.read()
                self.assertEqual(got, data, f"Mismatch for mode={mode}")

if __name__ == "__main__":
    unittest.main()
