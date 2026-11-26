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

---

### 2. Firewall & Static NAT Rules (`/network/firewall_rules.txt`)
Covers both **Cisco ASA ACL + Static NAT** (for Cisco Packet Tracer / ASA demos) and **Linux `iptables`** equivalents enforcing strict zone-to-zone segmentation:

```text
! ============================================================================
! CISCO ASA FIREWALL & STATIC NAT CONFIGURATION (Task 4 - Banking Backend)
! Interfaces: outside (Internet), dmz (10.10.1.0/24), inside-app (10.10.2.0/24), inside-data (10.10.3.0/24)
! ============================================================================

! Static NAT: Map public gateway IP 203.0.113.10 to DMZ Reverse Proxy/WAF 10.10.1.10
object network OBJ-WAF-PROXY
 host 10.10.1.10
 nat (dmz,outside) static 203.0.113.10

! Outside -> DMZ: Allow HTTPS (TCP 443) only to WAF/API Gateway; block direct DB/App access
access-list OUTSIDE-IN extended permit tcp any host 10.10.1.10 eq 443 log informational
access-list OUTSIDE-IN extended deny ip any any log warnings
access-group OUTSIDE-IN in interface outside

! DMZ -> Application Zone: Allow WAF (10.10.1.10) to API backend (10.10.2.10) on TCP 8000 only
access-list DMZ-IN extended permit tcp host 10.10.1.10 host 10.10.2.10 eq 8000
access-list DMZ-IN extended deny ip any any log warnings
access-group DMZ-IN in interface dmz

! Application Zone -> Data Zone: Allow API (10.10.2.10) to Data Zone DBs (10.10.3.10-12) on TCP 5432 only
access-list APP-IN extended permit tcp host 10.10.2.10 10.10.3.0 255.255.255.0 eq 5432
access-list APP-IN extended deny ip any any log warnings
access-group APP-IN in interface inside-app

! Data Zone: Deny all unsolicited inbound traffic (blocks external laptop -> DB attempts)
access-list DATA-IN extended deny ip any any log alerts
access-group DATA-IN in interface inside-data

! ============================================================================
! LINUX IPTABLES EQUIVALENT (Host/Zone Enforcement)
! ============================================================================
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# Allow established/related return traffic
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Internet -> DMZ (HTTPS 443 only)
iptables -A FORWARD -i eth0 -o eth1 -p tcp --dport 443 -m conntrack --ctstate NEW -j ACCEPT

# DMZ -> Application Zone (API port 8000 only)
iptables -A FORWARD -i eth1 -o eth2 -p tcp -s 10.10.1.10 -d 10.10.2.10 --dport 8000 -j ACCEPT

# Application Zone -> Data Zone (PostgreSQL 5432 only)
iptables -A FORWARD -i eth2 -o eth3 -p tcp -s 10.10.2.10 -d 10.10.3.0/24 --dport 5432 -j ACCEPT