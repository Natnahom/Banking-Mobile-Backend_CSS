"""Task 2.3 - Argon2id password hashing for D1 (Credentials Store). Mitigates T1."""
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4,
                     hash_len=32, salt_len=16)   # 64 MiB, 3 passes, 4 lanes


def hash_password(password: str) -> str:
    return _ph.hash(password)                    # random 16-byte salt embedded in output


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _ph.verify(stored_hash, password)
    except VerificationError:                    # mismatch or malformed hash
        return False


if __name__ == "__main__":
    import time
    t0 = time.perf_counter()
    h = hash_password("C0rrect-Horse-Battery!")
    print(h[:40] + "...", f"({(time.perf_counter() - t0) * 1000:.0f} ms)")
    print("correct :", verify_password(h, "C0rrect-Horse-Battery!"))
    print("wrong   :", verify_password(h, "guess123"))
