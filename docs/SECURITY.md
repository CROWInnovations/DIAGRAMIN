# DIAGRAMIN Security & Zero-Leakage Architecture

Back to **[Main README](../README.md)** · See also **[User Guide](./USER_GUIDE.md)** · **[CLI & Integrations](./CLI_AND_INTEGRATIONS.md)**

---

## 1. Local-Only Privacy Guarantee

- **Loopback-Only Binding (`127.0.0.1:8088`)**: `run-local.sh` binds strictly to `127.0.0.1`—never `0.0.0.0`—so DIAGRAMIN is never exposed to your LAN or the internet unless you explicitly place it behind your own authenticated TLS reverse proxy.
- **Zero External CDNs or Telemetry**: `mermaid.min.js` is bundled locally under `static/vendor/` and locked down with `Content-Security-Policy: default-src 'self'`.
- **Automatic OPSEC Secret Shield**: Secret files (`.env`, `.pem`, `.key`, `.pfx`, `.p12`, `.jks`, SSH keys, SQLite DBs, and vault files) are blocked from ever being displayed in the code drawer or sent to a local LLM prompt, and inline credential patterns are automatically scrubbed.

---

## 2. Post-Quantum Cryptography (NIST CNSA 2.0 Category 5)

Implemented in `app/crypto_vault.py`:

- **Vault Encryption at Rest**: Optional Git Personal Access Tokens are sealed locally using **NIST FIPS 203 `ML-KEM-1024` + `X25519`** hybrid key encapsulation -> domain-separated **`HKDF-SHA-384`** -> **`AES-256-GCM`** authenticated encryption, written atomically with `0600` owner-only permissions.
- **Composite Digital Signatures**: Vault envelopes and exported Architecture/SBOM Attestation bundles are signed with **NIST FIPS 204 `ML-DSA-87` + `Ed25519`** composite signatures (both classical and post-quantum signatures must verify; any 1-bit tamper fails closed).

---

## 3. Application & Database Attack Protections

| Threat Category | Protection Enforced in DIAGRAMIN |
| :--- | :--- |
| **Per-Field Input Validation (`app/security.py`)** | Every API input enforces type, length, regex, and control-character (`0x00–0x1F`) validation. Git refs reject leading dashes (`--upload-pack` option injection), subpaths reject leading `/` and `..`, and canvas coordinates reject `NaN` / `Infinity`. |
| **SQL Injection & DB Tampering (`app/server.py`)** | 100% `?`-parameterized SQLite queries with `PRAGMA trusted_schema = OFF; PRAGMA cell_size_check = ON;`, plus per-row domain-separated **`HMAC-SHA-384`** integrity tags that automatically evict tampered SQLite rows. |
| **Cross-Site Scripting — XSS (`app/deep_inspector.py`, `static/`)** | DOM rendering uses `textContent` and `createElementNS` (never raw untrusted `innerHTML`); Mermaid runs at `securityLevel: "strict"` with `click` / `<script>` / `javascript:` stripping; SVG & standalone `.html` exports strip scripts, `<foreignObject>`, inline `on*=` handlers, and enforce a cryptographic `nonce` CSP. |
| **Cross-Site Request Forgery — Localhost CSRF (`app/server.py`)** | Mutating `/api/*` requests verify `Origin` and `Sec-Fetch-Site` headers, blocking cross-origin browser requests from external websites (`HTTP 403`). |
| **Server-Side Request Forgery — SSRF (`app/security.py`, `app/ingestor.py`)** | Remote Git fetches allow **HTTPS only** (plain `http://` is rejected), verify hostnames against an explicit allowlist, resolve DNS `A`/`AAAA` records to block loopback (`127.0.0.0/8`, `::1`), cloud metadata (`169.254.0.0/16`), IPv4-mapped IPv6, multicast, and private IPs, and clone with `-c http.followRedirects=false -c core.hooksPath=/dev/null -c core.symlinks=false -c submodule.recurse=false`. |
| **Archive Uploads & Denial-of-Service (`app/security.py`)** | Request body limits (`256 KiB` JSON / `16 MiB` archives), per-IP sliding-window rate limiting, and a sandboxed `.zip`/`.tar.gz` unpacker enforcing a `25:1` compression ratio cap, `64 MiB` total size limit, `2,500` entry limit, and zero symlinks or `..` traversal. |

---

## 4. Running the Security Verification Suite

`tests/test_diagramin.py` tests positive functionality alongside active exploit vectors (1-bit PQC envelope & attestation tampering, SQLi & direct on-disk SQLite row tampering, SVG/HTML/Mermaid XSS payloads, cross-origin CSRF, oversized `413` bodies, SSRF metadata/loopback targets, malicious symlink/traversal ZIP archives, and null-byte/path-traversal inputs):

```bash
.venv/bin/pytest -v
```
