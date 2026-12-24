from functools import wraps
from typing import Any, Callable
try:  # works as `python -m auth.rbac_and_idor` and as `python auth/rbac_and_idor.py`
    from .auth_service import decode_jwt_secure, issue_jwt
except ImportError:
    from auth_service import decode_jwt_secure, issue_jwt

VALID_ROLES = {"Customer", "Support", "Admin"}


def require_role(*allowed_roles: str) -> Callable:
    for r in allowed_roles:
        if r not in VALID_ROLES:
            raise ValueError(f"Unknown role configured: {r}")

    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            token = kwargs.get("token")
            if not token:
                raise PermissionError("Missing Bearer token.")

            claims = decode_jwt_secure(token)
            role = claims.get("role")
            if role not in allowed_roles:
                raise PermissionError(
                    f"Access denied: role '{role}' lacks required role {allowed_roles}."
                )

            kwargs["current_user"] = claims
            return func(*args, **kwargs)

        return wrapper

    return decorator


# Protected endpoint from Task 1 DFD (DF3 large transfer approval)
@require_role("Admin")
def approve_large_transfer(
    transfer_id: str,
    token: str,
    transfers_db: dict[str, dict[str, Any]],
    current_user: dict[str, Any] | None = None,
) -> dict[str, Any]:
    transfer = transfers_db.get(transfer_id)
    if not transfer:
        raise LookupError("Transfer not found.")
    transfer["status"] = "APPROVED"
    transfer["approved_by"] = current_user["sub"] if current_user else "unknown"
    return transfer


# --- IDOR Demonstration: GET /api/record/{id} (DF2) ---

ACCOUNTS_DB = {
    "rec-1001": {"record_id": "rec-1001", "owner_id": "usr-101", "balance": 25400.75},
    "rec-2002": {"record_id": "rec-2002", "owner_id": "usr-202", "balance": 98000.00},
}


def get_record_vulnerable(record_id: str, token: str) -> dict[str, Any]:
    """
    VULNERABLE (IDOR): Authenticates the JWT, but never checks whether
    claims['user_id'] owns record['owner_id']. Any logged-in user can change
    {id} and read another customer's account record.
    """
    _ = decode_jwt_secure(token)
    record = ACCOUNTS_DB.get(record_id)
    if not record:
        raise LookupError("Record not found.")
    return record


def get_record_secure(record_id: str, token: str) -> dict[str, Any]:
    """
    SECURE (IDOR Fixed): Verifies the requester owns the record. No role bypass:
    Support/Admin staff use separate, audited endpoints (least privilege).
    """
    claims = decode_jwt_secure(token)
    record = ACCOUNTS_DB.get(record_id)
    if not record:
        raise LookupError("Record not found.")

    requester_id = claims.get("user_id")

    if record["owner_id"] != requester_id:
        raise PermissionError("Forbidden: you do not own this account record.")

    return record


def main() -> None:
    alice_token = issue_jwt({"username": "alice", "user_id": "usr-101", "role": "Customer"})
    admin_token = issue_jwt({"username": "admin_ops", "user_id": "usr-900", "role": "Admin"})

    transfers_db = {
        "tx-501": {"transfer_id": "tx-501", "amount": 250000.00, "status": "PENDING_APPROVAL"}
    }

    # 1. RBAC test on @require_role("Admin")
    try:
        approve_large_transfer("tx-501", token=alice_token, transfers_db=transfers_db)
    except PermissionError as exc:
        print("RBAC blocked Customer approval:", exc)

    approved = approve_large_transfer("tx-501", token=admin_token, transfers_db=transfers_db)
    print("Admin approved transfer:", approved)

    # 2. IDOR test on GET /api/record/{id}
    leaked = get_record_vulnerable("rec-2002", token=alice_token)
    print("Vulnerable endpoint leaked usr-202 record to alice:", leaked)

    try:
        get_record_secure("rec-2002", token=alice_token)
    except PermissionError as exc:
        print("Secure endpoint blocked IDOR attempt:", exc)

    own_rec = get_record_secure("rec-1001", token=alice_token)
    print("Secure endpoint allowed alice's own record:", own_rec)


if __name__ == "__main__":
    main()