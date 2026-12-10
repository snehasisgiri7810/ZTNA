# ZeroGate — Zero Trust Network Access (ZTNA) Prototype

**ZeroGate** is a full-stack Zero Trust Network Access (ZTNA) application built with **React + TypeScript + Tailwind CSS**, **Node.js + Express**, **Firebase Authentication**, and **Firestore**.

> **Core Principle**: *Never trust, always verify. Deny by default.* Every request to an internal application passes through a server-side Policy Enforcement Point (PEP) evaluating identity, role, device posture, context, tunnel state, and live risk score.

---

## Architecture Diagram

```mermaid
flowchart LR
  User["User / Browser<br/>(HTTPS / TLS 1.3 + Passkey / TOTP)"] --> IdP["Identity Provider & Auth Server<br/>(scrypt + RFC 6238 TOTP + Firebase Google SSO + WebAuthn)"]
  IdP --> PA["Policy Administrator<br/>(Signed HMAC Bearer Tokens, 15m Idle / 8h Max, Instant Revoke)"]
  User --> Tunnel["Encrypted Client Tunnel (SIMULATED)<br/>(ChaCha20-Poly1305 / WireGuard-over-TLS)"]
  Tunnel --> FW["Perimeter Firewall & DNS Sinkhole (SIMULATED)<br/>(GeoIP / Tor Drops + Domain Blocklist)"]
  FW --> PEP["Policy Enforcement Point (Server PEP)<br/>& ZTNA Application Proxy"]
  PA --> PEP
  PE["Policy Engine & Risk Scorer (0–100)<br/>(RBAC + ABAC + Device Posture + Context)"] --> PEP
  DLP["Traffic Inspection & DLP Scanner<br/>(SSN, Luhn PAN, API Keys, PEM, IBAN)"] --> PEP
  PEP -->|"Authorized via SDP Only"| Conn1["ztna-conn-hr-01 → HR Portal"]
  PEP -->|"Authorized via SDP Only"| Conn2["ztna-conn-fin-02 → Finance Ledger"]
  PEP -->|"Authorized via SDP Only"| Conn3["ztna-conn-sre-03 → DevOps Cluster"]
  PEP --> SIEM["Tamper-Evident SHA-256 Audit Log<br/>& Threat Alerts → SIEM JSON / Webhook"]
```

```
Browser Client (In-Memory Bearer Token, HTTPS)
   ├──> Auth Server / IdP (Password scrypt + TOTP + Google SSO + WebAuthn + Sim mTLS)
   ├──> Policy Administrator (15m idle / 8h max lifetime, live revocation)
   └──> Encrypted Tunnel (SIMULATED) ─> Perimeter Firewall (SIMULATED) ─> Server PEP & Proxy
                                                                             │
        ┌────────────────────────────────────────────────────────────────────┴──────────────────────────────┐
        ▼                                                                                                   ▼
  Policy Engine + Risk Scorer (0–100) + DLP Inspector                                            Micro-Segmented Apps (SDP)
  • Role & Attribute checks (RBAC/ABAC)                                                          • Workforce HR Portal
  • Endpoint Posture (OS, encryption, AV, patch, firewall)                                       • Finance Treasury & Ledger
  • Context (Geo, UTC hours, Tor/VPN, Impossible Travel)                                         • DevOps Production Cluster
  • Threat Alerts + SHA-256 Hash-Chained Audit Log + SIEM JSON/Webhook
```

---

## Real vs. Simulated Implementation Matrix

| Capability | Status | What ZeroGate Implements | Real Production Replacement |
|---|---|---|---|
| **Password Auth & Brute-Force Lockout** | **Real** | Server `crypto.scryptSync` salted hashes, constant-time compare, 5-attempt lockout | Enterprise IdP (Okta, Entra ID, Keycloak) |
| **Google Single Sign-On** | **Real** | Firebase Authentication popup + server-verified ID token | OIDC / SAML 2.0 Enterprise Federation |
| **TOTP MFA** | **Real** | RFC 6238 SHA-1 6-digit OTPs + QR code enrollment | Hardware/Mobile Authenticator TOTP or FIDO2 |
| **Biometric Passkeys** | **Real + Fallback** | Real `navigator.credentials` WebAuthn flow + explicit `SIMULATED` fallback for headless/sandbox browsers | FIDO2 / WebAuthn CTAP2 roaming & platform authenticators |
| **mTLS Client Certificates** | **Simulated** (`SIMULATED`) | Server-issued X.509 metadata, serial numbers, SHA-256 fingerprints, revocation checks | Private PKI (`step-ca`, HashiCorp Vault PKI, SPIFFE/SPIRE) terminated at Envoy/NGINX TLS edge |
| **Email Verification** | **Simulated** (`SIMULATED`) | One-time verification token preview & server validation | Transactional SMTP / SES / SendGrid |
| **Endpoint Security Agent & Posture** | **Simulated** (`SIMULATED`) | Adjustable posture toggles (disk encryption, AV, patch level, firewall, screen lock, MDM) scored server-side | CrowdStrike Falcon, SentinelOne, Jamf Pro, Microsoft Intune |
| **Policy Engine, Risk Score & PEP** | **Real** | Server-side RBAC/ABAC, 0–100 risk engine, step-up MFA enforcement, dynamic session revocation | OPA (Open Policy Agent) + Envoy External Authorization (`ext_authz`) |
| **Software-Defined Perimeter (SDP) & App Proxy** | **Real** | Dark-cloud app hiding, admin approval workflow, server-gated proxy routes to 3 interactive demo apps | Cloudflare Access, Zscaler Private Access, Pomerium |
| **Encrypted Tunnel & Connectors** | **Simulated** (`SIMULATED`) | Per-session virtual IP, cipher telemetry, Connect/Disconnect gate enforced on `/api/proxy/*` | WireGuard kernel tunnels, Cloudflare `cloudflared`, Tailscale |
| **Threat Detection & DLP** | **Real** | Brute-force, impossible travel, posture compromise, SDP probe detection + SSN/Luhn/Key/PEM DLP scanner | CrowdStrike LogScale / Splunk / Nightfall DLP / Envoy WASM |
| **DNS Security & Firewall Rules** | **Simulated** (`SIMULATED`) | Sinkhole domain blocklist, hit counters, packet & proxy GeoIP/Tor firewall rules | Cisco Umbrella / Cloudflare Gateway DNS, Palo Alto NGFW / eBPF / `nftables` |
| **Audit Trail & SIEM Export** | **Real** | SHA-256 hash-chained immutable log verification, JSON SIEM bundle download, HTTPS webhook dispatch (+ optional `SIMULATED` receiver) | Splunk HEC, Datadog Logs, Elastic SIEM, AWS Security Lake |

---

## Seeded Demo Personas

All seeded personas are loaded with one click on the Sign-In screen (`Fill admin`, `Fill employee`, `Fill contractor`) and have a **"Fill Demo TOTP Code"** helper during MFA verification:

- **Admin**: `admin@zerogate.io` (`ZeroGate!Admin2026`) — Marcus Vance, Security Operations
- **Employee**: `elena.employee@zerogate.io` (`ZeroGate!Emp2026`) — Elena Rostova, Platform Engineering
- **Contractor**: `carlos.contractor@zerogate.io` (`ZeroGate!Cont2026`) — Carlos Mendez, External Audit Partner (unpatched BYOD posture `65/100`, 0 apps visible in SDP initially)

---

## Step-by-Step Verification & Test Guide

### 1. Automated Unit Tests & Build
```bash
npx tsx --test server/policyEngine.test.ts server/secopsEngine.test.ts server/auth.test.ts
npm run lint
npm run build
```

### 2. Phase 1 — Authentication, MFA & Session Lifecycle
1. Click **Fill admin** → **Continue to MFA Verification** → **Fill Demo TOTP Code** → **Verify OTP & Enter ZeroGate**.
2. Open **Identity & MFA** to test issuing/revoking a simulated mTLS client certificate or registering a WebAuthn/simulated passkey.
3. Open **Session Manager** and click **Test Idle Expiry** (or **Revoke**) to confirm the Policy Administrator immediately rejects stale tokens with `401`.

### 3. Phase 2 — Device Posture, Policy Engine & PEP
1. Log in as **Employee** (`Fill employee`) and open **Device & Posture**.
2. In the **Endpoint Security Agent (`SIMULATED`)** panel, disable **Full-Disk Encryption** and **Endpoint Antivirus** and click **Sync Posture to Server** — observe posture score drop and trust shift to `untrusted`.
3. Open **Policies & PEP**, select **HR Workforce Directory Policy**, toggle **Unfamiliar Location (+18)** and **Untrusted VPN / Tor (+25)**, and click **Evaluate PEP Access** — verify risk spikes above threshold and dynamically revokes the session (`DYNAMIC_SESSION_REVOKED`).
4. Restore healthy posture via **Restore Healthy** on the device card.

### 4. Phase 3 — Software-Defined Perimeter, App Portal & ZTNA Proxy
1. Log in as **Contractor** (`Fill contractor`) and open **App Portal & Proxy**. Observe **`3 apps hidden by SDP`** (or `2` if HR was approved).
2. Submit an **Application Access Request** for **Workforce HR Portal** (or **Finance Treasury & Ledger**).
3. Sign in as **Admin**, open **App Portal & Proxy**, approve the pending request in **Application Access Approval Queue**, and test opening **HR**, **Finance** (Release Wire), and **DevOps** (Rotate Key / Toggle Canary).
4. Click **Disconnect Tunnel** and attempt **Open via ZTNA Proxy** — verify the server rejects the request (`403 TUNNEL_DISCONNECTED`). Reconnect the tunnel.

### 5. Phase 4 — Security Operations, Attack Simulator & SIEM Export
1. As **Admin**, open **SecOps & Admin**.
2. In **Live Attack Simulator**, choose **Elena Rostova** and click **Run Full Attack Chain** (or trigger individual stages: Risky Device, Impossible Travel + Tor, 5x Brute-Force Lockout, DLP Exfiltration Probe).
3. Observe live updates:
   - **Open Threat Alerts** increases with brute-force, impossible travel, posture compromise, firewall, and DLP alerts.
   - **Live Sessions & Risk Scores** reflects Elena's revoked session (and any active session can be killed immediately via **Revoke Now**).
4. Test **Traffic Inspection & DLP** with the prefilled SSN + AWS key payload (`DLP Verdict: BLOCKED`) and clean sample (`DLP Verdict: CLEAN`).
5. Test **DNS Security Sinkhole** with `malicious-c2.example` and **Perimeter Firewall Rules** with `RU` + `Tor Exit Node`.
6. Click **Export SIEM JSON** to download the full SHA-256 hash-chained audit + alert bundle, or dispatch to the **SIEM Webhook** (`Use Local Receiver (SIMULATED)` or a valid public HTTPS collector URL).
