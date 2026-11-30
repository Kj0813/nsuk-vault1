ENCRYPTED PERSONAL DATA VAULT
Nasarawa State University, Keffi (NSUK) — Final Year Project
Version 3 (Polished UI + Full Feature Set)

============================================================
QUICK START (Windows)
============================================================

1. Install Python 3.11 or newer from https://www.python.org/downloads/
   - IMPORTANT: Tick "Add Python to PATH" during installation.

2. Extract this entire ZIP into a folder (example: Desktop\DataVault).

3. Double-click  run_windows.bat

4. Wait for packages to install (needs internet the first time only).

5. Open Chrome or Edge and go to:  http://127.0.0.1:5000

6. First visit → you will see the Setup page.
   Create the Security Administrator:
   - Username (e.g. admin)
   - Login password (at least 10 characters)
   - Vault passphrase (at least 12 characters)  ← THIS PROTECTS ALL KEYS

7. Sign in and explore:
   - Dashboard (stats + activity)
   - Manage Records (encrypt / decrypt personal data)
   - Users & Roles (create Staff, Auditor, Data Subject accounts)
   - Key Management (view hierarchy + rotate KEK)
   - Evaluation (run real AES-256-GCM / AES-128-GCM / ChaCha20 benchmarks)
   - Security Tests (tampering detection, wrong-key rejection, nonce freshness)
   - Audit Logs (append-only trail)
   - Consent Centre

============================================================
DEMO WALKTHROUGH FOR DEFENSE
============================================================

A. Start the server with run_windows.bat
B. Sign in as Security Administrator
C. Create 1–2 extra users (Authorised Staff + Compliance Auditor)
D. Go to Manage Records → Add New Record
   - Enter a synthetic label and personal data
   - Enter the vault passphrase
   - Record appears with green "Encrypted" badge
E. Click the eye icon → enter passphrase → plaintext is shown (decrypted in memory only)
F. Key Management → explain Master Key → KEK → DEK hierarchy
G. Evaluation → Run Benchmark (30 runs) → show measured ms and chart
H. Security Tests → All Tests Passed banner
I. Audit Logs → show LOGIN, RECORD_ENCRYPTED, BENCHMARK_RUN, etc.

============================================================
IMPORTANT NOTES
============================================================

- Research prototype only. Use synthetic / fake data.
- The vault passphrase is NEVER stored. If you lose it, records cannot be decrypted.
- Database file is vault.db (created on first run). Keep a backup before key rotation.
- Session secret is development-only. Do not deploy beyond localhost without changing it.

Cryptographic design:
  Master Key (scrypt from passphrase) → wraps KEK → KEK wraps unique DEK per record
  → DEK encrypts payload with AES-256-GCM (authenticated encryption)

Mapped to NDPA 2023 Section 39 and GAID 2025 principles.

Good luck with your defense!
