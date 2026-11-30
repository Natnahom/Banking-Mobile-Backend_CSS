"""Task 3.3 / 3.4 - RBAC decorator and IDOR prevention on the FastAPI endpoints."""
from functools import wraps
from fastapi import Depends, FastAPI, Header, HTTPException
from .auth_service import Unauthorized, verify_access_token

app = FastAPI()
D2 = {"ACCT_1001": {"owner_id": "U1001", "balance": "152340.75"},   # decrypted view of D2
      "ACCT_1002": {"owner_id": "U1002", "balance": "98000.00"}}


def verify_jwt(authorization: str = Header(...)) -> dict:
    try:
        return verify_access_token(authorization.removeprefix("Bearer "))
    except Unauthorized:
        raise HTTPException(401, "Invalid or forged access token.")


def require_role(required_role: str):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            user = kwargs.get("current_user")
            if not user or user.get("role") != required_role:
                raise HTTPException(403, f"Requires role: {required_role}")
            return func(*args, **kwargs)
        return wrapper
    return decorator


@app.put("/api/transfers/{transfer_id}/approve")        # DFD endpoint, T6
@require_role("Admin")
def approve_high_value_transfer(transfer_id: str,
                                current_user: dict = Depends(verify_jwt)):
    return {"transfer": transfer_id, "status": "approved", "by": current_user["sub"]}


@app.get("/vulnerable/api/record/{account_id}")         # demonstration only: IDOR
def get_account_vulnerable(account_id: str, claims: dict = Depends(verify_jwt)):
    record = D2.get(account_id)                          # no ownership check
    if not record:
        raise HTTPException(404, "Account record not found.")
    return record


@app.get("/api/record/{account_id}")                    # production endpoint, T4
def get_account_secure(account_id: str, claims: dict = Depends(verify_jwt)):
    record = D2.get(account_id)
    if not record:
        raise HTTPException(404, "Account record not found.")
    if record["owner_id"] != claims["sub"]:              # IDOR defence: owner must match
        raise HTTPException(403, "Unauthorized: you do not own this account record.")
    return record


if __name__ == "__main__":
    import time
    import jwt
    from fastapi.testclient import TestClient
    from .auth_service import SECRET

    def token(sub, role):
        now = int(time.time())
        return {"Authorization": "Bearer " + jwt.encode(
            {"sub": sub, "role": role, "iat": now, "exp": now + 600}, SECRET, "HS256")}

    c, alice = TestClient(app), token("U1001", "Customer")
    adm, ap = token("A1", "Admin"), "/api/transfers/TXN_88/approve"
    for label, r in [
        ("vulnerable route, ACCT_1002 as U1001", c.get("/vulnerable/api/record/ACCT_1002", headers=alice)),
        ("secure route,     ACCT_1002 as U1001", c.get("/api/record/ACCT_1002", headers=alice)),
        ("secure route,     ACCT_1001 as U1001", c.get("/api/record/ACCT_1001", headers=alice)),
        ("approve transfer as Customer", c.put(ap, headers=alice)),
        ("approve transfer as Admin", c.put(ap, headers=adm))]:
        print(f"{label:40s}: HTTP {r.status_code}")
