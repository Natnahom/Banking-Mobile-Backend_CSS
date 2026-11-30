"""Task 2.1 - AES-256-GCM encryption of a record in D2 (Accounts DB). Mitigates T4."""
import json
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_record(key: bytes, record: dict, record_id: str) -> bytes:
    nonce = os.urandom(12)                       # unique 96-bit nonce per encryption
    ct_and_tag = AESGCM(key).encrypt(
        nonce, json.dumps(record).encode(), record_id.encode())  # record_id = AAD
    return nonce + ct_and_tag                    # nonce || ciphertext || 16-byte tag


def decrypt_record(key: bytes, blob: bytes, record_id: str) -> dict:
    nonce, ct_and_tag = blob[:12], blob[12:]
    return json.loads(AESGCM(key).decrypt(nonce, ct_and_tag, record_id.encode()))


if __name__ == "__main__":
    key = AESGCM.generate_key(bit_length=256)    # 256-bit key from the OS CSPRNG
    rec = {"owner_id": "U1001", "balance": "152340.75", "name": "Abebe K."}
    blob = encrypt_record(key, rec, "ACCT_1001")
    print("decrypted :", decrypt_record(key, blob, "ACCT_1001"))
    bad = blob[:-1] + bytes([blob[-1] ^ 1])
    for label, b, rid in [("tampered ciphertext", bad, "ACCT_1001"),
                          ("swapped record_id (AAD)", blob, "ACCT_1002")]:
        try:
            decrypt_record(key, b, rid)
        except InvalidTag:
            print(f"rejected  : {label}")
