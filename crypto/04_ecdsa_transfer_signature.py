import base64
import json
import time
import uuid
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_transfer(private_key: ec.EllipticCurvePrivateKey, payload: dict) -> str:
    sig = private_key.sign(canonical(payload), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(sig).decode("ascii")


def verify_transfer(
    public_key: ec.EllipticCurvePublicKey, payload: dict, signature_b64: str
) -> bool:
    try:
        sig_bytes = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        public_key.verify(sig_bytes, canonical(payload), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def main() -> None:
    customer_priv = ec.generate_private_key(ec.SECP256R1())
    customer_pub = customer_priv.public_key()

    other_priv = ec.generate_private_key(ec.SECP256R1())

    payload = {
        "from_account": "acc-1001",
        "to_account": "acc-2002",
        "amount": 50000.00,
        "currency": "ETB",
        "timestamp": int(time.time()),
        "nonce": uuid.uuid4().hex[:8],
    }

    sig = sign_transfer(customer_priv, payload)
    print(f"Signature (b64): {sig[:48]}...")
    print("Valid transfer         :", verify_transfer(customer_pub, payload, sig))

    tampered_dest = {**payload, "to_account": "acc-9999"}
    print("Altered destination    :", verify_transfer(customer_pub, tampered_dest, sig))

    tampered_amount = {**payload, "amount": 500000.00}
    print("Altered amount         :", verify_transfer(customer_pub, tampered_amount, sig))

    forged_sig = sign_transfer(other_priv, payload)
    print("Signed by someone else :", verify_transfer(customer_pub, payload, forged_sig))


if __name__ == "__main__":
    main()