import json
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_record(record: dict, key: bytes, record_id: str) -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")
    nonce = os.urandom(12)
    aad = record_id.encode("utf-8")
    plaintext = json.dumps(record).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce + ciphertext


def decrypt_record(blob: bytes, key: bytes, record_id: str) -> dict:
    if len(blob) < 28:  # 12-byte nonce + at least 16-byte GCM tag
        raise ValueError("Invalid ciphertext blob.")
    nonce, ciphertext = blob[:12], blob[12:]
    aad = record_id.encode("utf-8")
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))


def main() -> None:
    key = AESGCM.generate_key(bit_length=256)
    record_id = "acc-1001"
    sample_record = {
        "owner": "Abebe Kebede",
        "national_id": "ET-4455-8891",
        "account_type": "Savings",
        "balance": 25400.75,
    }

    stored_blob = encrypt_record(sample_record, key, record_id)
    print(f"Stored in D2 ({record_id}, hex): {stored_blob.hex()[:64]}...")

    decrypted = decrypt_record(stored_blob, key, record_id)
    print("Decrypted record:", decrypted)

    # Test 1: Tampered ciphertext byte
    tampered = bytearray(stored_blob)
    tampered[-1] ^= 0xFF
    try:
        decrypt_record(bytes(tampered), key, record_id)
        print("Tampered ciphertext: ACCEPTED (unexpected)")
    except InvalidTag:
        print("Tampered ciphertext: REJECTED (InvalidTag)")

    # Test 2: Copied blob moved to another row/record_id (AAD mismatch)
    try:
        decrypt_record(stored_blob, key, "acc-2002")
        print("Moved to other row: ACCEPTED (unexpected)")
    except InvalidTag:
        print("Moved to other row: REJECTED (AAD mismatch)")


if __name__ == "__main__":
    main()