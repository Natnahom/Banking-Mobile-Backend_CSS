import base64
import datetime
import json
import os
import time
from functools import wraps
from pathlib import Path
from urllib.parse import unquote_plus
from typing import Any, Callable

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

app = FastAPI(title="ExampleBank Security Architecture Demo (Tasks 1–4)")

STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# ==============================================================================
# TASK 2 CRYPTO ENGINE (AES-256-GCM, Argon2id, ECDSA P-256)
# ==============================================================================
AES_DATA_KEY = AESGCM.generate_key(bit_length=256)

ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

# Verified against when the username is unknown, so response time does not reveal valid accounts.
DUMMY_HASH = ph.hash("dummy-password")


def encrypt_record(record: dict[str, Any], record_id: str) -> str:
    nonce = os.urandom(12)
    aad = record_id.encode("utf-8")
    ct = AESGCM(AES_DATA_KEY).encrypt(nonce, json.dumps(record).encode("utf-8"), aad)
    return (nonce + ct).hex()

def decrypt_record(blob_hex: str, record_id: str) -> dict[str, Any]:
    blob = bytes.fromhex(blob_hex)
    nonce, ct = blob[:12], blob[12:]
    pt = AESGCM(AES_DATA_KEY).decrypt(nonce, ct, record_id.encode("utf-8"))
    return json.loads(pt.decode("utf-8"))

def canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

def sign_transfer(private_key: ec.EllipticCurvePrivateKey, payload: dict[str, Any]) -> str:
    sig = private_key.sign(canonical(payload), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(sig).decode("ascii")

def verify_transfer(
    public_key: ec.EllipticCurvePublicKey, payload: dict[str, Any], signature_b64: str
) -> bool:
    try:
        sig_bytes = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        public_key.verify(sig_bytes, canonical(payload), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False

# ==============================================================================
# TASK 3 IDENTITY, JWT (HS256), TOTP MFA & RBAC
# ==============================================================================
# DEMO ONLY: in production the secret comes from a secrets manager / environment variable.
JWT_SECRET = os.environ.get("JWT_SECRET", "examplebank-demo-hs256-secret-key-2026")
JWT_ALGORITHM = "HS256"

def decode_jwt_secure(token: str) -> dict[str, Any]:
    # Algorithm pinned (blocks alg=none) and the key claims are mandatory.
    return jwt.decode(
        token,
        JWT_SECRET,
        algorithms=[JWT_ALGORITHM],
        options={"require": ["exp", "iat", "sub", "role"]},
    )

def require_role(*allowed_roles: str) -> Callable:
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            claims = kwargs.get("claims")
            if not claims or claims.get("role") not in allowed_roles:
                role = claims.get("role") if claims else "Anonymous"
                raise HTTPException(
                    status_code=403,
                    detail=f"RBAC Blocked: role '{role}' lacks required role {list(allowed_roles)}.",
                )
            return func(*args, **kwargs)
        return wrapper
    return decorator

# ==============================================================================
# SIMULATED DATA ZONE STORES (D1 Credentials, D2 Accounts AES-GCM, D3 Audit Log)
# ==============================================================================
alice_totp_secret = pyotp.random_base32()
bob_totp_secret = pyotp.random_base32()
admin_totp_secret = pyotp.random_base32()

alice_ec_priv = ec.generate_private_key(ec.SECP256R1())
bob_ec_priv = ec.generate_private_key(ec.SECP256R1())
admin_ec_priv = ec.generate_private_key(ec.SECP256R1())

D1_CREDENTIALS_STORE: dict[str, dict[str, Any]] = {
    "alice": {
        "user_id": "usr-101",
        "username": "alice",
        "account_id": "acc-1001",
        "password_hash": ph.hash("AlicePass!2026"),
        "role": "Customer",
        "totp_secret": alice_totp_secret,
        "ec_priv": alice_ec_priv,
        "ec_pub": alice_ec_priv.public_key(),
    },
    "bob": {
        "user_id": "usr-202",
        "username": "bob",
        "account_id": "acc-2002",
        "password_hash": ph.hash("BobPass!2026"),
        "role": "Customer",
        "totp_secret": bob_totp_secret,
        "ec_priv": bob_ec_priv,
        "ec_pub": bob_ec_priv.public_key(),
    },
    "admin_ops": {
        "user_id": "usr-900",
        "username": "admin_ops",
        "account_id": "acc-9000",
        "password_hash": ph.hash("AdminSecure!2026"),
        "role": "Admin",
        "totp_secret": admin_totp_secret,
        "ec_priv": admin_ec_priv,
        "ec_pub": admin_ec_priv.public_key(),
    },
}

# D2 Accounts database stores ONLY AES-256-GCM encrypted hex blobs
D2_ACCOUNTS_DB: dict[str, dict[str, Any]] = {
    "acc-1001": {
        "record_id": "acc-1001",
        "owner_id": "usr-101",
        "encrypted_blob": encrypt_record(
            {
                "owner": "Alice Bekele",
                "national_id": "ET-4455-8891",
                "account_type": "Savings",
                "balance": 25400.75,
                "currency": "ETB",
            },
            "acc-1001",
        ),
    },
    "acc-2002": {
        "record_id": "acc-2002",
        "owner_id": "usr-202",
        "encrypted_blob": encrypt_record(
            {
                "owner": "Bob Tadesse",
                "national_id": "ET-7788-1122",
                "account_type": "Checking",
                "balance": 98000.00,
                "currency": "ETB",
            },
            "acc-2002",
        ),
    },
}

D3_TRANSACTION_LOG: list[dict[str, Any]] = []
USED_NONCES: set[str] = set()
ZONE_EVENTS: list[dict[str, str]] = []

def log_event(zone: str, flow: str, status: str, detail: str) -> None:
    ZONE_EVENTS.insert(
        0,
        {
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "zone": zone,
            "flow": flow,
            "status": status,
            "detail": detail,
        },
    )
    del ZONE_EVENTS[25:]

# ==============================================================================
# TASK 4 DMZ WAF MIDDLEWARE (SQLi & Path Traversal Inspection)
# ==============================================================================
@app.middleware("http")
async def dmz_waf_middleware(request: Request, call_next: Callable):
    raw_target = unquote_plus(f"{request.url.path}?{request.url.query}")  # decode %20, %2e, ...
    malicious_markers = ("union select", "or 1=1", "drop table", "../", "%2e%2e")
    hit = next((m for m in malicious_markers if m in raw_target.lower()), None)
    if hit:
        rule = "400003" if hit in ("../", "%2e%2e") else "400002"   # path traversal / SQL injection
        log_event("DMZ (WAF)", request.url.path, "BLOCKED (403)", f"ModSecurity rule {rule} triggered on suspicious URI/query")
        return JSONResponse(
            status_code=403,
            content={"detail": "DMZ WAF Blocked: Malicious pattern detected (ModSecurity rules 400002/400003)."},
        )
    return await call_next(request)

# ==============================================================================
# API MODELS & ENDPOINTS (DF1, DF2, DF3 + Admin Approval + Security Lab Tests)
# ==============================================================================
class LoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str

class TransferRequest(BaseModel):
    from_account: str
    to_account: str
    amount: float
    tamper_after_sign: bool = False

class ForgeJwtRequest(BaseModel):
    forged_role: str = "Admin"

def get_bearer_claims(authorization: str | None) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer JWT token.")
    token = authorization.split(" ", 1)[1].strip()
    try:
        return decode_jwt_secure(token)
    except jwt.InvalidTokenError as exc:
        log_event("Application Zone", "JWT Verify", "REJECTED (401)", str(exc))
        raise HTTPException(status_code=401, detail=f"Invalid JWT rejected: {exc}")

@app.get("/")
def serve_index():
    return FileResponse(str(STATIC_DIR / "index.html"))

@app.get("/api/demo/state")
def get_demo_state():
    """Returns live TOTP codes for easy demo testing plus encrypted D2 rows and D3 logs."""
    users_preview = []
    for u in D1_CREDENTIALS_STORE.values():
        users_preview.append(
            {
                "username": u["username"],
                "user_id": u["user_id"],
                "account_id": u["account_id"],
                "role": u["role"],
                "password_hint": {   # DEMO ONLY: never expose this in a real system
                    "alice": "AlicePass!2026",
                    "bob": "BobPass!2026",
                    "admin_ops": "AdminSecure!2026",
                }[u["username"]],
                "live_totp": pyotp.TOTP(u["totp_secret"]).now(),
                "argon2_prefix": u["password_hash"][:42] + "...",
            }
        )
    return {
        "users": users_preview,
        "d2_encrypted_rows": [
            {
                "record_id": r["record_id"],
                "owner_id": r["owner_id"],
                "ciphertext_preview": r["encrypted_blob"][:72] + "...",
            }
            for r in D2_ACCOUNTS_DB.values()
        ],
        "d3_transactions": D3_TRANSACTION_LOG,
        "zone_events": ZONE_EVENTS,
    }

# DF1: POST /api/login (Argon2id + TOTP MFA + HS256 JWT)
@app.post("/api/login")
def api_login(req: LoginRequest):
    user = D1_CREDENTIALS_STORE.get(req.username)
    try:
        valid_pw = ph.verify(user["password_hash"] if user else DUMMY_HASH, req.password)
    except (VerifyMismatchError, InvalidHashError):
        valid_pw = False
    valid_totp = bool(user) and pyotp.TOTP(user["totp_secret"]).verify(req.totp_code.strip(), valid_window=1)

    if not (user and valid_pw and valid_totp):
        # The server log keeps the real reason; the client always gets the same generic message.
        reason = "unknown user" if not user else ("Argon2id mismatch" if not valid_pw else "invalid TOTP code")
        log_event("Application Zone", "DF1 POST /api/login", "DENIED (401)", f"{reason} for '{req.username}'")
        raise HTTPException(status_code=401, detail="Invalid credentials.")

    now = datetime.datetime.now(datetime.timezone.utc)
    claims = {
        "sub": user["username"],
        "user_id": user["user_id"],
        "account_id": user["account_id"],
        "role": user["role"],
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(minutes=30)).timestamp()),
    }
    token = jwt.encode(claims, JWT_SECRET, algorithm=JWT_ALGORITHM)
    log_event("Application Zone", "DF1 POST /api/login", "SUCCESS (200)", f"Argon2id + TOTP verified; HS256 JWT issued for {user['username']} ({user['role']})")
    return {"access_token": token, "token_type": "Bearer", "claims": claims}

# DF2: GET /api/record/{record_id} (Secure IDOR Check + AES-256-GCM Decryption)
@app.get("/api/record/{record_id}")
def api_get_record_secure(record_id: str, authorization: str | None = Header(default=None)):
    claims = get_bearer_claims(authorization)
    row = D2_ACCOUNTS_DB.get(record_id)
    if not row:
        raise HTTPException(status_code=404, detail="Account record not found.")

    if row["owner_id"] != claims["user_id"]:  # strict ownership: no role bypass (least privilege)
        log_event(
            "Application Zone",
            f"DF2 GET /api/record/{record_id}",
            "BLOCKED IDOR (403)",
            f"User {claims['sub']} ({claims['user_id']}) tried reading {row['owner_id']}'s record",
        )
        raise HTTPException(
            status_code=403,
            detail=f"IDOR Blocked: '{claims['sub']}' does not own account '{record_id}'.",
        )

    decrypted = decrypt_record(row["encrypted_blob"], record_id)
    log_event(
        "Data Zone (D2)",
        f"DF2 GET /api/record/{record_id}",
        "ALLOWED (200)",
        f"Ownership verified; AES-256-GCM decrypted {record_id} with AAD='{record_id}'",
    )
    return {
        "mode": "SECURE (Ownership Checked + AES-256-GCM Decrypted)",
        "record_id": record_id,
        "encrypted_blob_preview": row["encrypted_blob"][:64] + "...",
        "decrypted_data": decrypted,
    }

# Vulnerable comparison endpoint for live IDOR demo
@app.get("/api/vulnerable/record/{record_id}")
def api_get_record_vulnerable(record_id: str, authorization: str | None = Header(default=None)):
    claims = get_bearer_claims(authorization)
    row = D2_ACCOUNTS_DB.get(record_id)
    if not row:
        raise HTTPException(status_code=404, detail="Account record not found.")

    decrypted = decrypt_record(row["encrypted_blob"], record_id)
    log_event(
        "Data Zone (D2)",
        f"VULN GET /api/vulnerable/record/{record_id}",
        "IDOR LEAK (200)",
        f"Missing ownership check leaked {row['owner_id']}'s decrypted record to {claims['sub']}",
    )
    return {
        "mode": "VULNERABLE (No Ownership Check — IDOR Exploit)",
        "record_id": record_id,
        "decrypted_data": decrypted,
    }

# DF3: POST /api/transfers (ECDSA P-256 Digital Signature + Nonce + D3 Append-Only Log)
@app.post("/api/transfers")
def api_create_transfer(req: TransferRequest, authorization: str | None = Header(default=None)):
    claims = get_bearer_claims(authorization)
    user = D1_CREDENTIALS_STORE[claims["sub"]]

    if req.from_account != user["account_id"] and claims["role"] != "Admin":
        raise HTTPException(status_code=403, detail="Cannot initiate transfer from another user's account.")

    payload = {
        "from_account": req.from_account,
        "to_account": req.to_account,
        "amount": round(req.amount, 2),
        "currency": "ETB",
        "timestamp": int(time.time()),
        "nonce": os.urandom(16).hex(),  # 128-bit anti-replay nonce
    }

    # Client phone signs payload with ECDSA P-256 private key
    signature_b64 = sign_transfer(user["ec_priv"], payload)

    # Optional MITM / Tamper simulation
    received_payload = dict(payload)
    if req.tamper_after_sign:
        received_payload["amount"] = round(req.amount * 10, 2)

    if abs(int(time.time()) - received_payload["timestamp"]) > 120:
        raise HTTPException(status_code=400, detail="Stale timestamp rejected.")

    if received_payload["nonce"] in USED_NONCES:
        raise HTTPException(status_code=409, detail="Replay attack detected: nonce already used.")

    if not verify_transfer(user["ec_pub"], received_payload, signature_b64):
        log_event(
            "Application Zone",
            "DF3 POST /api/transfers",
            "REJECTED ECDSA (400)",
            "ECDSA P-256 signature verification failed (payload tampered in transit)",
        )
        raise HTTPException(
            status_code=400,
            detail="ECDSA P-256 Signature Invalid: Payload integrity check failed (tampering detected).",
        )

    USED_NONCES.add(received_payload["nonce"])
    needs_admin = received_payload["amount"] >= 50000.0
    tx_id = f"tx-{len(D3_TRANSACTION_LOG) + 501}"

    tx_entry = {
        "transfer_id": tx_id,
        "initiated_by": claims["sub"],
        "payload": received_payload,
        "ecdsa_signature_b64": signature_b64,
        "status": "PENDING_ADMIN_APPROVAL" if needs_admin else "COMPLETED",
        "approved_by": None,
    }
    D3_TRANSACTION_LOG.insert(0, tx_entry)

    log_event(
        "Data Zone (D3)",
        "DF3 POST /api/transfers",
        "SIGNED & LOGGED (200)",
        f"{tx_id} ({received_payload['amount']} ETB) verified via ECDSA P-256 -> {tx_entry['status']}",
    )
    return tx_entry

# DF3 Admin Approval: PUT /api/transfers/{transfer_id}/approve (@require_role("Admin"))
@require_role("Admin")
def _approve_transfer_handler(transfer_id: str, claims: dict[str, Any]) -> dict[str, Any]:
    for tx in D3_TRANSACTION_LOG:
        if tx["transfer_id"] == transfer_id:
            tx["status"] = "APPROVED_AND_SETTLED"
            tx["approved_by"] = claims["sub"]
            return tx
    raise HTTPException(status_code=404, detail="Transfer ID not found.")

@app.put("/api/transfers/{transfer_id}/approve")
def api_approve_transfer(transfer_id: str, authorization: str | None = Header(default=None)):
    claims = get_bearer_claims(authorization)
    try:
        tx = _approve_transfer_handler(transfer_id=transfer_id, claims=claims)
        log_event(
            "Application Zone",
            f"PUT /api/transfers/{transfer_id}/approve",
            "APPROVED (200)",
            f"Admin '{claims['sub']}' passed @require_role('Admin') check",
        )
        return tx
    except HTTPException as exc:
        if exc.status_code == 403:
            log_event(
                "Application Zone",
                f"PUT /api/transfers/{transfer_id}/approve",
                "BLOCKED RBAC (403)",
                exc.detail,
            )
        raise

# Security Lab Tests (JWT 'none' attack & Network Perimeter simulation)
@app.post("/api/lab/test-jwt-none")
def api_test_jwt_none(req: ForgeJwtRequest):
    header_b64 = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    body_bytes = json.dumps({"sub": "attacker", "role": req.forged_role, "exp": 9999999999}).encode()
    payload_b64 = base64.urlsafe_b64encode(body_bytes).decode().rstrip("=")
    forged_token = f"{header_b64}.{payload_b64}."
    try:
        decode_jwt_secure(forged_token)
        return {"blocked": False}
    except jwt.InvalidTokenError as exc:
        log_event("Application Zone", "JWT 'none' Attack Test", "BLOCKED (401)", str(exc))
        return {
            "blocked": True,
            "forged_token": forged_token,
            "reason": f"Rejected by algorithms=['HS256'] whitelist: {exc}",
        }

@app.post("/api/lab/simulate-db-probe")
def api_simulate_external_db_probe():
    log_event(
        "Perimeter Firewall (Task 4)",
        "External Host -> Data Zone :5432",
        "DENIED BY ACL",
        "Cisco ASA OUTSIDE_IN ACL (only gateway 10.10.1.10:443 is permitted) dropped direct TCP 5432 access to D2",
    )
    return {
        "blocked": True,
        "source": "External Laptop (Internet)",
        "destination": "10.10.3.21:5432 (D2 Accounts DB)",
        "rule": "access-list OUTSIDE_IN extended deny ip any any log critical",
        "snort_alert": "SECURITY ALERT: unauthorized direct DB connection attempt (sid:2000001)",
    }