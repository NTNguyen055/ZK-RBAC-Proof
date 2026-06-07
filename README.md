# ZKP-RBAC: Zero-Knowledge Role-Based Access Control

<div align="center">

![ZK-RBAC Banner](https://img.shields.io/badge/Zero--Knowledge-Authentication-7c3aed?style=for-the-badge&logo=shield&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=for-the-badge&logo=flask&logoColor=white)
![Circom](https://img.shields.io/badge/Circom-2.1.4-6B21A8?style=for-the-badge)
![snarkjs](https://img.shields.io/badge/snarkjs-0.7.1-F59E0B?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)

**A privacy-preserving authentication system built on ZK-SNARKs and Merkle Trees.**  
*Prove you belong. Reveal nothing.*

[Overview](#-overview) · [Theory](#-cryptographic-foundation) · [Architecture](#-system-architecture) · [Demo](#-running-the-demo) · [Security](#-security-hardening) · [Results](#-project-outcomes)

</div>

---

## 🎯 Overview

**ZKP-RBAC** is a Zero-Trust authentication system that enables users to prove role membership and access rights **without ever revealing their password or identity** to the server. The system combines:

- **ZK-SNARKs** (Zero-Knowledge Succinct Non-Interactive Arguments of Knowledge) for cryptographic proofs
- **Merkle Trees** with Poseidon hash for efficient and ZK-friendly membership proofs
- **Role-Based Access Control (RBAC)** enforced at the cryptographic level

> **Core Privacy Guarantee**: The server learns *only* that the user is a valid member of a department — nothing else. No passwords are transmitted or stored.

### Problem Statement

Traditional authentication systems have a fundamental privacy issue:
- Passwords are sent to the server (even if hashed)
- The server knows *who* is logging in and *when*
- A database breach exposes all credentials

ZKP-RBAC eliminates these risks through **cryptographic zero-knowledge proofs**.

---

## 🔐 Cryptographic Foundation

### Zero-Knowledge Proofs — The Core Idea

A Zero-Knowledge Proof allows a **Prover** (user) to convince a **Verifier** (server) that they know a secret, satisfying three mathematical properties:

| Property | Definition | In This System |
|---|---|---|
| **Completeness** | A valid prover always succeeds | Legitimate employees always authenticate |
| **Soundness** | An invalid prover cannot fake a proof | Non-employees cannot forge valid proofs |
| **Zero-Knowledge** | The verifier learns nothing beyond "valid/invalid" | Server never knows the user's password |

### ZK-SNARKs with Groth16

This project uses the **Groth16 proving system** — the most widely deployed ZK-SNARK scheme, used in Zcash and major blockchain applications.

- **Proof size**: ~128 bytes (constant, regardless of circuit complexity)
- **Verification time**: < 100ms (constant-time verification)
- **Setup**: Requires a one-time **Trusted Setup** (Powers of Tau ceremony)

### Poseidon Hash Function

Unlike SHA-256 or Keccak, **Poseidon** is specifically designed to be efficient inside ZK circuits:

```
Standard hash (SHA-256):   ~20,000 constraints per call → too expensive for ZK
Poseidon hash:             ~240 constraints per call   → ZK-friendly
```

Poseidon is used at two levels:
1. **Leaf hash**: `leaf = Poseidon(email_bigint, secret_bigint)` — identity commitment
2. **Node hash**: `node = Poseidon(left_child, right_child)` — tree structure

### Merkle Tree Membership Proof

The system organizes employee credentials as a **Binary Merkle Tree**:

```
                    [Root]                    ← Public: stored on server per department
                   /       \
              [H₀₁]        [H₂₃]
             /     \       /    \
         [H₀]    [H₁] [H₂]   [H₃]          ← Leaves: Poseidon(email, secret)
          ↑
     alice's leaf
```

**Authentication flow**: Alice computes her leaf hash client-side, then generates a ZK proof that her leaf exists somewhere in the tree — without revealing *which* leaf or the underlying secret.

### The Circuit — `merkle_proof.circom`

The ZK circuit enforces the following constraint (written in Circom DSL):

```circom
template MerkleProof(depth) {
    signal input  leaf;              // Poseidon(email, secret) — private
    signal input  path_elements[];   // Sibling nodes — private
    signal input  path_index[];      // Direction bits (0=left, 1=right) — private
    signal input  root;              // Expected Merkle root — PUBLIC

    signal output isValid;           // 1 if proof is valid

    // Reconstruct root by hashing up the Merkle path
    // Compare computed root with expected root
    isValid === 1;  // Circuit constraint — invalid proof = unprovable
}
```

The constraint `isValid === 1` means: **a proof cannot be generated unless the leaf genuinely exists in the tree**. This is the mathematical soundness guarantee of ZK-SNARKs.

---

## 🏗️ System Architecture

```
┌────────────────────────────────────────────────────────────────────┐
│                          CLIENT BROWSER                            │
│                                                                    │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │              create_proof.js (Client-Side Only)              │  │
│  │                                                              │  │
│  │  email + secret  →  Poseidon(email, secret)  →  leaf_hash   │  │
│  │  leaf_hash + Merkle path  →  Groth16 Prover  →  [proof, π]  │  │
│  │                                                              │  │
│  │  ⚠️  SECRET NEVER LEAVES THE BROWSER                        │  │
│  └─────────────────────────────┬────────────────────────────────┘  │
│                                │  HTTP POST: { proof, publicSignals }
└────────────────────────────────┼───────────────────────────────────┘
                                 │
                                 ▼
┌────────────────────────────────────────────────────────────────────┐
│                        FLASK SERVER (Python)                       │
│                                                                    │
│  Rate Limiter  →  snarkjs groth16 verify  →  Role Resolution       │
│                        │                          │                │
│                    [VALID]                    [ROLE=finance]       │
│                        │                          │                │
│                        └──────────┬───────────────┘                │
│                                   │                                │
│                              session['user_role'] = role           │
│                                   │                                │
│                         Redirect → /home/finance-dashboard         │
└────────────────────────────────────────────────────────────────────┘
```

### Data Flow: What the Server Knows vs. What It Doesn't

| Information | Server Knows? | Why |
|---|---|---|
| User's password/secret | ❌ Never | Never transmitted — client hashes first |
| Which leaf authenticated | ❌ Never | ZK property — proof reveals nothing about witness |
| User's department (role) | ✅ Yes | Derived from Merkle root matching |
| Whether proof is valid | ✅ Yes | Verified via `verification_key.json` |

---

## 🛠️ Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| **ZK Circuit** | [Circom 2.1.4](https://docs.circom.io/) | DSL for writing arithmetic circuits |
| **Proving System** | [snarkjs](https://github.com/iden3/snarkjs) (Groth16) | Generate & verify ZK proofs |
| **Hash Function** | [Poseidon](https://www.poseidon-hash.info/) (circomlib) | ZK-friendly hash for Merkle tree |
| **Client Proof Gen** | JavaScript (Browser) | Client-side proof generation via WASM |
| **Backend** | Python / Flask 3.0 | Server-side verification & session management |
| **Rate Limiting** | Flask-Limiter | Protect endpoints from brute-force |
| **Styling** | TailwindCSS | Modern, responsive UI |

---

## 📁 Project Structure

```
ZKP-RBAC/
│
├── circuits/
│   └── merkle_proof.circom         # ZK circuit definition (Groth16, depth=3)
│
├── outputs/                        # Compiled circuit artifacts
│   ├── merkle_proof.wasm           # Compiled circuit (WebAssembly)
│   ├── merkle_proof_final.zkey     # Proving key (from Trusted Setup)
│   └── verification_key.json       # Verifying key (used by server)
│
├── merkle/
│   ├── create_root.py              # Setup script: build initial Merkle trees
│   └── poseidon_hash.js            # Node.js Poseidon hash helper
│
├── roots/                          # Merkle tree state per department
│   ├── it.json                     # { root, leaves[], emails[] }
│   ├── hr.json
│   ├── finance.json
│   └── sales.json
│
├── employees/                      # Legacy setup data (empty after setup)
│   └── employees_*.json            # Wiped post-setup — server stores NO secrets
│
├── web/
│   ├── prover/
│   │   ├── server.py               # Flask backend (verify, RBAC, session)
│   │   ├── index.html              # Login page (ZK proof generation)
│   │   └── static/
│   │       ├── create_proof.js     # Client-side proof generation logic
│   │       └── bundle.umd.js       # circomlibjs bundle (Poseidon in browser)
│   │
│   ├── Register/
│   │   └── register.html           # Employee self-registration
│   │
│   ├── Delete/
│   │   └── Delete.html             # Admin: remove employees from tree
│   │
│   └── home/
│       ├── it-dashboard.html       # Role-specific dashboards
│       ├── hr-dashboard.html
│       ├── finance-dashboard.html
│       ├── sales-dashboard.html
│       └── changePass.js           # ZK-based password change flow
│
├── ptau/                           # Powers of Tau ceremony files
├── requirements.txt                # Python dependencies
├── .env                            # Environment variables (gitignored)
├── .env.example                    # Template for environment setup
└── .gitignore
```

---

## 🚀 Running the Demo

### Prerequisites

```bash
# Check versions
node --version    # >= 16.0.0 required (for snarkjs CLI)
python --version  # >= 3.8 required
```

### Step 1: Install Dependencies

```bash
# Python dependencies
pip install -r requirements.txt

# Node dependencies (for Poseidon hash helper)
npm install
```

### Step 2: Configure Environment

```bash
# Copy the environment template
cp .env.example .env

# Generate a secure Flask secret key
python -c "import secrets; print(secrets.token_hex(32))"

# Edit .env and set your generated key
# FLASK_SECRET_KEY=<your-generated-key>
```

### Step 3: Start the Server

```bash
cd web/prover
python server.py
```

Expected output:
```
[CONFIG] Loaded environment from: /path/to/ZKP-RBAC/.env
 * Running on http://127.0.0.1:5001
```

### Step 4: Register a Test Employee

1. Open `http://localhost:5001/register`
2. Enter a work email: `alice@it.company.com`
3. Enter a secret key: `mysecret123`
4. Click **Register Securely**

> The system computes `leaf = Poseidon(email_bigint, secret_bigint)` client-side and sends only the **hash** to the server. The secret never leaves your browser.

### Step 5: Authenticate with ZK Proof

1. Open `http://localhost:5001/`
2. Enter the same email and secret
3. Click **Generate Proof Input**
4. Watch the browser generate a Groth16 proof (2–5 seconds)
5. Server verifies the proof in < 100ms → redirect to IT dashboard

### Step 6: Test Role Isolation

Try navigating to `/home/finance-dashboard.html` while logged in as an IT employee. The server enforces role-based access and redirects you back to the correct dashboard.

---

## 🔬 How Proof Generation Works (Step-by-Step)

```
Client Browser                              Server
     │                                         │
     │  1. User enters email + secret           │
     │                                         │
     │  2. Fetch /roots/it.json ──────────────>│
     │  <── { root, leaves[], emails[] } ──────│
     │                                         │
     │  3. Compute leaf = Poseidon(email, secret) [CLIENT SIDE]
     │                                         │
     │  4. Find leaf in leaves[] → index = 2   │
     │                                         │
     │  5. Build Merkle path (sibling nodes)   │
     │     path_elements = [H₃, H₀₁]          │
     │     path_index = [1, 0]                 │
     │                                         │
     │  6. Run Groth16 prover (WASM, ~3s)      │
     │     input = { leaf, path_elements,      │
     │               path_index, root }         │
     │     output = { proof π, publicSignals } │
     │                                         │
     │  7. POST /verify_login ────────────────>│
     │     { proof: π, publicSignals }          │
     │                                         │
     │                        8. snarkjs groth16 verify
     │                           (verification_key.json)
     │                                         │
     │                        9. Extract verified_root
     │                           from publicSignals
     │                                         │
     │                        10. Match root → role = "it"
     │                                         │
     │  <── { success: true, role: "it",  ─────│
     │        redirect_url: "/home/it-..." }   │
     │                                         │
     │  11. Redirect to IT dashboard           │
```

---

## 🛡️ Security Hardening

This project implements multiple security layers beyond the ZK cryptography:

### Authentication & Session
| Fix | Implementation |
|---|---|
| Flask secret key from env | `os.environ.get('FLASK_SECRET_KEY')` — not hardcoded |
| Session-only storage | `sessionStorage` (cleared on tab close) instead of `localStorage` |
| Protected admin routes | `@login_required` decorator on `/delete`, `/get_leaves`, `/delete_leaves` |
| Debug mode off | `FLASK_DEBUG=False` in `.env` — no Werkzeug interactive debugger |

### ZK Property Preservation
| Fix | Implementation |
|---|---|
| No secret storage | `employees_*.json` wiped — server stores only `leaf_hash` in `roots/*.json` |
| No `/add_employee` endpoint | Removed — secret was being sent to server during registration |
| No `/update_employee_secret` | Removed — new secret was sent in plaintext during password change |

### IDOR Prevention
```python
# BEFORE (vulnerable): Server trusted client-supplied index
index = int(data['index'])           # Attacker sends index=0 → hijacks admin
roots['leaves'][index] = new_leaf

# AFTER (fixed): Server resolves index from leaf hash
old_leaf = str(data.get('old_leaf'))
index = roots['leaves'].index(old_leaf)  # Lookup by hash — no client control
```

### Rate Limiting (Flask-Limiter)
```
POST /verify_login     →  10 req/min, 30 req/hour   (brute-force ZK proof)
POST /check_email      →  20 req/min                 (email enumeration)
POST /register         →  5 req/min, 20 req/hour     (Merkle tree flooding)
POST /delete_leaves    →  10 req/min                 (admin delete abuse)
All routes             →  300 req/hour               (default global limit)
```

### XSS Prevention
```javascript
// BEFORE: innerHTML with server/user data → XSS vector
statusDiv.innerHTML = `<div>Error: ${err}</div>`;   // Dangerous

// AFTER: Safe setStatus() helper using textContent
function setStatus(type, message) {
    const text = document.createElement('span');
    text.textContent = message;    // Auto-escaped — cannot inject HTML
    wrapper.appendChild(text);
}
```

### Concurrent Request Safety
```python
# BEFORE: Single shared file → race condition with concurrent logins
proof_path = "outputs/proof.json"      # Two users → file overwrite

# AFTER: UUID-scoped temp files → isolated per request
request_id = str(uuid.uuid4())
proof_path = f"outputs/proof_{request_id}.json"   # Unique per request
# Always cleaned up in finally block
```

---

## 📊 Project Outcomes

### What Was Built

| Component | Status | Description |
|---|---|---|
| Circom ZK Circuit | ✅ Complete | Merkle membership proof, depth=3, Groth16 |
| Client-side Prover | ✅ Complete | Browser-native proof generation via WASM |
| Server-side Verifier | ✅ Complete | snarkjs groth16 verify with UUID-safe temp files |
| RBAC Enforcement | ✅ Complete | Root-to-role mapping, session-based access control |
| Employee Registration | ✅ Complete | ZK-safe: leaf_hash only, secret never reaches server |
| ZK Password Change | ✅ Complete | Re-prove old identity before committing new leaf |
| Rate Limiting | ✅ Complete | Flask-Limiter on all sensitive endpoints |
| XSS Prevention | ✅ Complete | textContent-based safe status rendering |
| IDOR Fix | ✅ Complete | Server-side index resolution from leaf hash |

### Performance Metrics

| Operation | Time | Notes |
|---|---|---|
| ZK Proof Generation | 2–5 seconds | Client-side, WASM Groth16 prover |
| ZK Proof Verification | < 100ms | Server-side, constant time |
| Merkle Tree Update | < 50ms | On registration or password change |
| Max Department Size | 8 members | Circuit depth=3; adjustable by recompiling |

### Security Properties Achieved

- ✅ **Password-less transmission** — secret never sent over the network
- ✅ **Zero-knowledge membership** — server cannot determine which employee authenticated
- ✅ **Cryptographic role binding** — roles are encoded in the Merkle tree, not just a claim
- ✅ **Replay prevention** — proof is tied to the current Merkle root; stale proofs fail
- ✅ **IDOR-free password change** — leaf position resolved server-side from cryptographic hash
- ✅ **Concurrent login safety** — UUID-scoped proof files prevent race conditions

---

## 🧪 Security Testing

### Test 1: Verify ZK Property — Secret Never Reaches Server

```bash
# Start server with request logging
cd web/prover && python server.py

# Login normally, then check server logs
# Expected: NO log lines containing "secret" or plaintext password
grep -i "secret\|password" server.log   # Should return 0 results
```

### Test 2: Attempt IDOR Attack on Password Change

```bash
# Login as alice (index=1), then attempt to change index=0 (another user)
curl -X POST http://localhost:5001/change_password \
  -H "Content-Type: application/json" \
  -d '{"new_leaf": "attacker_hash", "old_leaf": "nonexistent_hash", "role": "it"}'

# Expected response:
# {"success": false, "message": "Old password verification failed: leaf not found in tree!"}
```

### Test 3: Rate Limit Enforcement

```bash
# Flood /verify_login with 15 requests (limit: 10/min)
for i in {1..15}; do
  curl -s -o /dev/null -w "%{http_code}\n" \
    -X POST http://localhost:5001/verify_login \
    -H "Content-Type: application/json" \
    -d '{"proof": {}, "publicSignals": []}'
done
# Expected: First 10 = 400/500 (invalid proof), 11-15 = 429 Too Many Requests
```

### Test 4: Unauthorized Admin Access

```bash
# Access /delete without a session
curl -s -o /dev/null -w "%{http_code}" http://localhost:5001/delete
# Expected: 302 (redirect to /)

curl -s -o /dev/null -w "%{http_code}" \
  -X POST http://localhost:5001/get_leaves \
  -H "Content-Type: application/json" \
  -d '{"role": "it"}'
# Expected: 401 Unauthorized
```

---

## 🔭 Future Improvements

| Feature | Description | Complexity |
|---|---|---|
| **Larger Merkle Tree** | Increase depth to 20 for ~1M users (Sparse Merkle Tree) | Medium |
| **On-chain Verification** | Deploy `verifier.sol` to Ethereum/Polygon for trustless verification | High |
| **CSRF Protection** | Add `flask-wtf` for CSRF tokens on state-changing endpoints | Low |
| **Redis Rate Limiting** | Replace in-memory limiter with Redis backend for multi-process deployment | Low |
| **Nullifier System** | Add nullifiers to prevent proof replay across sessions | High |
| **Admin Role** | Dedicated admin role for employee management, separate from departments | Medium |

---

## 📚 References & Further Reading

- [ZK-SNARKs Explained — Vitalik Buterin](https://medium.com/@VitalikButerin/zk-snarks-under-the-hood-b33151a013f6)
- [Circom Documentation](https://docs.circom.io/)
- [Poseidon Hash Paper](https://eprint.iacr.org/2019/458.pdf)
- [Groth16 Original Paper](https://eprint.iacr.org/2016/260.pdf)
- [snarkjs GitHub Repository](https://github.com/iden3/snarkjs)
- [Merkle Proofs in ZK — 0xPARC](https://learn.0xparc.org/materials/circom/learning-group-1/circom-2)
- [Privacy Pass Protocol](https://privacypass.github.io/) — production ZK-based auth

---

## 👨‍💻 Author

**Nguyen Dep Trai**  
Security Engineering Intern — Zero-Trust Authentication Research  
📧 Built as part of internship research on privacy-preserving authentication systems

---

<div align="center">

*"The best password is the one the server never sees."*

**ZKP-RBAC** — Proving identity with mathematics, not trust.

</div>
