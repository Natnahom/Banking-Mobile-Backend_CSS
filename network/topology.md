# Banking Mobile Backend — Network Topology & Trust Zones

Maps directly to **Task 1 DFD** zones and **Tasks 2–3** services:
- **Internet (Untrusted):** Customer Mobile Banking App (and untrusted external clients).
- **DMZ (`10.10.1.0/24`):** Edge Firewall / Cisco ASA + Reverse Proxy & WAF (terminates TLS 1.3, enforces rate limits, inspects HTTP payloads).
- **Application Zone (`10.10.2.0/24`):** Internal API / Auth, Accounts, and Transfers services (`:8000`) enforcing JWT, TOTP MFA, `@require_role("Admin")`, IDOR checks, and ECDSA verification.
- **Data Zone (`10.10.3.0/24`):** Isolated storage tier (`:5432`) holding `D1 Credentials store` (Argon2id hashes + TOTP secrets), `D2 Accounts database` (AES-256-GCM encrypted balances/PII), and `D3 Transaction log` (ECDSA-signed transfer audit trail). No direct inbound access from the Internet or DMZ.


```mermaid
flowchart LR
    subgraph EXT["Internet (Untrusted)"]
        APP["Customer Mobile App"]
        ATK["External / Attacker Host"]
    end

    subgraph DMZ["DMZ Zone (10.10.1.0/24)"]
        FW["Perimeter Firewall / Cisco ASA"]
        WAF["Reverse Proxy & WAF (TLS 1.3)"]
    end

    subgraph APPZ["Application Zone (10.10.2.0/24)"]
        API["Banking API Services (:8000)\nAuth | Accounts | Transfers"]
    end

    subgraph DATAZ["Data Zone (10.10.3.0/24)"]
        D1["D1 Credentials Store"]
        D2["D2 Accounts DB (AES-256-GCM)"]
        D3["D3 Transaction Log (ECDSA)"]
    end

    APP -->|"HTTPS / TLS 1.3 (:443)"| FW
    ATK -.->|"Blocked by ACL"| FW
    FW -->|"Allowed :443"| WAF
    WAF -->|"Filtered API Traffic (:8000)"| API
    API -->|"DB Queries (:5432)"| D1
    API -->|"DB Queries (:5432)"| D2
    API -->|"Append Signed Logs (:5432)"| D3
