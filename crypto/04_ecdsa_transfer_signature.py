"""Task 2.4 - ECDSA P-256 signature over a transfer payload (DF3 -> D3). Mitigates T3."""
import json
import os
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def canonical(payload: dict) -> bytes:           # sorted keys, no spaces
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def sign_transfer(private_key, payload: dict) -> bytes:
    return private_key.sign(canonical(payload), ec.ECDSA(hashes.SHA256()))


def verify_transfer(public_key, payload: dict, signature: bytes) -> bool:
    try:
        public_key.verify(signature, canonical(payload), ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


if __name__ == "__main__":
    priv = ec.generate_private_key(ec.SECP256R1())          # lives in the phone's keystore
    tx = {"sender_id": "U1001", "receiver_id": "U2002", "amount": "75000.00",
          "currency": "ETB", "timestamp": int(time.time()), "nonce": os.urandom(16).hex()}
    sig = sign_transfer(priv, tx)
    print("valid signature   :", verify_transfer(priv.public_key(), tx, sig))
    tx["amount"] = "750000.00"                              # attacker edits the amount
    print("tampered payload  :", verify_transfer(priv.public_key(), tx, sig))
