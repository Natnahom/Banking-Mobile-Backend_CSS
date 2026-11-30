"""Task 3.1 - login(): Argon2id (Task 2) + TOTP + HS256 JWT."""
import importlib
import os
import time
import jwt
import pyotp

argon = importlib.import_module("crypto.03_argon2id_passwords")   # reuse Task 2 code
SECRET = os.environ.get("JWT_SECRET", "dev-only-secret-change-me-32-bytes!!")
D1 = {}                                        # stand-in for the Credentials DB
DUMMY_HASH = argon.hash_password("dummy-password")                 # equalise timing


class Unauthorized(Exception):
    pass


def login(username: str, password: str, totp_code: str) -> str:
    user = D1.get(username)
    pw_ok = argon.verify_password(user["pw_hash"] if user else DUMMY_HASH, password)
    totp_ok = bool(user) and pyotp.TOTP(user["totp_secret"]).verify(
        totp_code, valid_window=1)                                 # +/- 1 step of 30 s
    if not (user and pw_ok and totp_ok):
        raise Unauthorized("Invalid credentials")                  # one message for all
    now = int(time.time())
    claims = {"sub": user["id"], "role": user["role"],
              "iat": now, "exp": now + 1800}               # 30-minute lifetime
    return jwt.encode(claims, SECRET, algorithm="HS256")


def verify_access_token(token: str) -> dict:
    try:
        return jwt.decode(
            token, SECRET,
            algorithms=["HS256"],            # pinned: rejects alg=none, RS256, ...
            options={"require": ["exp", "iat", "sub", "role"]})
    except jwt.PyJWTError:
        raise Unauthorized("Invalid or forged access token.")


if __name__ == "__main__":
    secret = pyotp.random_base32()
    D1["abebe"] = {"id": "U1001", "role": "Customer", "totp_secret": secret,
                   "pw_hash": argon.hash_password("C0rrect-Horse-Battery!")}
    token = login("abebe", "C0rrect-Horse-Battery!", pyotp.TOTP(secret).now())
    print("claims:", verify_access_token(token))
    forged = jwt.encode({"sub": "U1001", "role": "Admin"}, key=None, algorithm="none")
    try:
        verify_access_token(forged)
    except Unauthorized as e:
        print("alg=none forgery rejected:", e)
    try:
        login("abebe", "wrong", pyotp.TOTP(secret).now())
    except Unauthorized as e:
        print("bad password:", e)
