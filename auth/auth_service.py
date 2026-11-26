import datetime
import time
from typing import Any
import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

JWT_SECRET = "change-this-to-a-strong-256-bit-secret-in-env"
JWT_ALGORITHM = "HS256"

# Same Argon2id parameters used in Task 2 (03_argon2id_passwords.py)
ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return ph.verify(stored_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def verify_totp(totp_secret: str, totp_code: str | None) -> bool:
    if not totp_code:
        return False
    totp = pyotp.TOTP(totp_secret)
    return bool(totp.verify(totp_code.strip(), valid_window=1))


def issue_jwt(user: dict[str, Any], expires_in_minutes: int = 30) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": user["username"],
        "user_id": user["user_id"],
        "role": user["role"],
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(minutes=expires_in_minutes)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_jwt_secure(token: str) -> dict[str, Any]:
    """
    Explicitly restricts decoding to algorithms=["HS256"].
    Why this stops the 'none' attack:
    Attackers sometimes tamper with a JWT header to set {"alg": "none"} and strip
    the signature so vulnerable decoders accept forged claims (e.g., role="Admin").
    Passing algorithms=["HS256"] and a non-empty secret forces cryptographic
    HMAC-SHA256 signature verification and rejects alg="none" or unsigned tokens.
    """
    return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])


def login(
    username: str,
    password: str,
    user_store: dict[str, dict[str, Any]],
    totp_code: str | None = None,
) -> dict[str, Any]:
    user = user_store.get(username)
    if not user:
        raise PermissionError("Invalid credentials.")

    if not verify_password(user["password_hash"], password):
        raise PermissionError("Invalid credentials.")

    if user.get("mfa_enabled", True):
        if not verify_totp(user["totp_secret"], totp_code):
            raise PermissionError("Invalid or missing TOTP MFA code.")

    token = issue_jwt(user)
    return {
        "access_token": token,
        "token_type": "Bearer",
        "role": user["role"],
    }


def main() -> None:
    alice_totp_secret = pyotp.random_base32()
    admin_totp_secret = pyotp.random_base32()

    # Simulated D1 Credentials store (from Task 1 DFD)
    users_db = {
        "alice": {
            "user_id": "usr-101",
            "username": "alice",
            "password_hash": ph.hash("AlicePass!2026"),
            "role": "Customer",
            "mfa_enabled": True,
            "totp_secret": alice_totp_secret,
        },
        "admin_ops": {
            "user_id": "usr-900",
            "username": "admin_ops",
            "password_hash": ph.hash("AdminSecure!2026"),
            "role": "Admin",
            "mfa_enabled": True,
            "totp_secret": admin_totp_secret,
        },
    }

    # 1. Successful login with password + TOTP MFA
    valid_code = pyotp.TOTP(alice_totp_secret).now()
    session = login("alice", "AlicePass!2026", users_db, totp_code=valid_code)
    claims = decode_jwt_secure(session["access_token"])
    print("Login succeeded. Decoded JWT claims:", claims)

    # 2. Failed login with wrong TOTP
    try:
        login("alice", "AlicePass!2026", users_db, totp_code="000000")
    except PermissionError as exc:
        print("Rejected bad MFA:", exc)

    # 3. Demonstrate blocking a forged 'alg: none' token
    header_b64 = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"  # {"alg":"none","typ":"JWT"}
    payload_b64 = "eyJzdWIiOiJhbGljZSIsInJvbGUiOiJBZG1pbiIsImV4cCI6OTk5OTk5OTk5OX0"
    forged_none_token = f"{header_b64}.{payload_b64}."
    try:
        decode_jwt_secure(forged_none_token)
    except jwt.InvalidTokenError as exc:
        print("Blocked JWT 'none' attack:", exc)


if __name__ == "__main__":
    main()