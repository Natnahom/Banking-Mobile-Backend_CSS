from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return ph.verify(stored_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def needs_upgrade(stored_hash: str) -> bool:
    return ph.check_needs_rehash(stored_hash)


def main() -> None:
    pw = "Str0ngBankPass!2026"
    hash_1 = hash_password(pw)
    hash_2 = hash_password(pw)

    print("Stored in D1:", hash_1)
    print("Correct password :", verify_password(hash_1, pw))
    print("Wrong password   :", verify_password(hash_1, "WrongPass123"))
    print("Unique salt      :", hash_1 != hash_2)
    print("Needs rehash     :", needs_upgrade(hash_1))


if __name__ == "__main__":
    main()