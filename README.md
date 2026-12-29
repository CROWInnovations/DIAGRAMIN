<p align="center">
  <img src="static/img/diagramin-banner.png" alt="We Be Diagramin! — DIAGRAMIN Mascot Banner" width="540" />
</p>

# DIAGRAMIN

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-7C3AED.svg)](./LICENSE)
[![Version: 2.0.1](https://img.shields.io/badge/Version-2.0.1-9353F3.svg)](./VERSION)
[![PQC: CNSA_2.0_ML--KEM--1024_&_ML--DSA--87](https://img.shields.io/badge/PQC-CNSA_2.0_ML--KEM--1024_%26_ML--DSA--87-4F46E5.svg)](#defense-in-depth-security--pqc-architecture)
[![Privacy: 100% Local](https://img.shields.io/badge/Privacy-100%25_Local_On--Premise-10B981.svg)](#defense-in-depth-security--pqc-architecture)

**DIAGRAMIN `v2.0.1`** (*"We Be Diagramin!"*) is a **100% local, private, on-premise interactive 3D repository architecture studio, code-health & security-surface analyzer, SBOM ledger, and Mermaid Live Editor**.

Point it at **any** public or private Git repository (`github.com`, `gitlab.com`, `bitbucket.org`, `codeberg.org`, or allowlisted self-hosted Git), upload an air-gapped `.zip`/`.tar.gz` snapshot, or select any local workspace folder—and DIAGRAMIN maps your codebase into an interactive 3D pastel architecture diagram **without ever sending a single byte of code or credentials to a 3rd-party cloud**.

![DIAGRAMIN v2.0.1 3D Architecture Studio](docs/screenshots/02-architecture-3d.png)

---

## What's New in `v2.0.0` (20 Enterprise & Developer Capabilities)

1. **3-Level Interactive Drill-Down (`System → Folder → File Symbols`)**: Click **`⤢ Drill Into Symbols`** on any folder or source file card to map internal classes, structs, functions, and intra-file call graphs powered by **`tree-sitter`** (`Python`, `JS/TS`, `Go`, `Rust`, `C`, `C++`) + Python `AST`.
2. **4 Diagram Perspectives (`Views ▾`)**: Switch seamlessly between the **3D Pastel System Map**, **Execution Sequence Diagram**, **Database & Model ER Diagram**, and **Deployment & Build Topology**.
3. **End-to-End Flow Tracer Lens**: Click any component to spotlight its complete upstream caller chain and downstream callee path while dimming unrelated noise.
4. **Git Branch / Tag / Commit Architecture Diff**: Compare any two Git branches, tags, or commits visually on the 3D canvas (`+ ADDED`, `~ MODIFIED`, `- REMOVED`).
5. **"Blast Radius" Upstream Impact Simulator**: Click any shared module or config to highlight every dependent service by hop distance (`IMPACT HOP 1..N`).
6. **Git Tag & Branch Time-Travel Selector**: Switch branches or release tags straight from the header bar.
7. **Animated Guided Camera Tour (`▶ Tour`)**: Smooth 100% local pan-and-zoom walkthrough across your architecture with live step captions.
8. **"Ask This Codebase" Grounded Local AI Visual Q&A**: Ask architecture questions inside **`Info ▾`**; your local loopback LLM answers strictly from real repository files and highlights the cited 3D cards on the canvas.
9. **1-Click Full Onboarding Docs `.zip` Pack**: Exports `ARCHITECTURE.md`, `SECURITY_AND_SBOM.md`, `diagram-3d.svg`, and `.mmd` diagrams in one archive.
10. **Attack-Surface & Trust-Boundary Security Lens**: Statically badges public API/CLI entrypoints (`ENTRY BOUNDARY`), process execution (`PROCESS EXEC`), SQL/database sinks (`SQL / DB SINK`), and crypto/auth modules (`CRYPTO / AUTH`).
11. **Code-Health & Circular-Dependency Heatmap**: Runs Tarjan's `O(V+E)` Strongly Connected Components algorithm to flag circular import loops (`CIRCULAR DEP`) and high-coupling hotspots.
12. **Inert Lockfile SBOM & License Compliance Ledger**: Extracts third-party dependencies (`requirements.txt`, `pyproject.toml`, `package.json`, `Cargo.toml`, `go.mod`) and detects repository `LICENSE` posture without executing package managers.
13. **Multi-Host Git Support**: Supports GitHub, GitLab, Bitbucket, Codeberg, and allowlisted self-hosted Gitea/Forgejo/GitLab Enterprise servers.
14. **Monorepo Subpath Scoping & Air-Gapped `.zip`/`.tar.gz` Upload**: Scope huge monorepos to a single service directory (`packages/api`) or upload offline `.zip`/`.tar.gz` archives into a zip-bomb-protected sandbox.
15. **Headless CLI & Git Pre-Commit Hook (`python3 -m app.cli`)**: Generate `.svg`, `ARCHITECTURE.md`, `.drawio`, `.excalidraw`, `.html`, and PQC attestations from scripts or Git hooks.
16. **Standalone Offline `.html`, Draw.io (`.drawio`), & Excalidraw (`.excalidraw`) Exports**: Share single-file nonce-CSP interactive HTML maps or editable whiteboard files.
17. **VS Code / Cursor / VSCodium Extension (`integrations/vscode-diagramin/`)**: View the 3D architecture map beside your editor and jump straight to clicked file lines.
18. **Compiler-Grade `tree-sitter` Multi-Language Parsing**: Native symbol extraction for Python, TypeScript/JavaScript, Go, Rust, C, and C++ plus deterministic multi-language fallback.
19. **Drag-to-Pin Custom 3D Layouts, Sticky Notes & Saved Views**: Hold `Shift + Drag` (or enable Drag-to-Pin in `Views ▾`) to customize card positions, attach plain-text sticky notes, and save named views to SQLite.
20. **NIST CNSA 2.0 (`ML-KEM-1024`, `ML-DSA-87`) Vault, Signed Attestations & Tauri Desktop Wrapper**: Seals credentials and signs architecture/SBOM attestation bundles with CNSA 2.0 Category 5 hybrid post-quantum cryptography, plus `integrations/desktop-tauri/` for native desktop packaging.

---

## Screenshots

### Home Omnibar Launcher (Multi-Host Git, Subpath Scoping & Air-Gapped Archive Upload)
![DIAGRAMIN Home Omnibar](docs/screenshots/01-home-launcher.png)

### Security Attack-Surface Lens & Animated Guided Tour (`▶ Tour`)
![DIAGRAMIN Security Lens and Guided Tour](docs/screenshots/04-security-lens-and-tour.png)

### 100% Local Split-Pane Mermaid Live Studio + AI Co-Pilot
![DIAGRAMIN Local Mermaid Live Studio](docs/screenshots/03-local-mermaid-studio.png)

---

## Quick Start (Local Loopback Only)

DIAGRAMIN binds strictly to `127.0.0.1:8088` by default so it never broadcasts on your network unless you explicitly place it behind your own authenticated TLS reverse proxy.

```bash
git clone https://github.com/CROWInnovations/DIAGRAMIN.git
cd DIAGRAMIN
bash ./run-local.sh
```

Then open `http://127.0.0.1:8088/` in your local browser.

### Headless CLI Usage

```bash
# Map any local repository or Git repo into 3D SVG, Markdown, Draw.io, Excalidraw & PQC Attestation
.venv/bin/python -m app.cli map ./ \
  --svg ./diagram-3d.svg \
  --markdown ./ARCHITECTURE.md \
  --drawio ./architecture.drawio \
  --attestation ./architecture.pqc.json

# Verify an ML-DSA-87 + Ed25519 signed architecture attestation bundle
.venv/bin/python -m app.cli verify-attestation ./architecture.pqc.json

# Install a Git pre-commit hook inside a local repository to keep architecture docs fresh
.venv/bin/python -m app.cli install-hook /path/to/your-git-repo --docs-dir docs/architecture
```

### Optional Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DIAGRAMIN_PORT` | `8088` | Local loopback port for `run-local.sh`. |
| `DIAGRAMIN_PROJECTS_ROOT` | `~/Projects` | Local workspace directory allowed for `local/<project>` scanning. |
| `DIAGRAMIN_ALLOWED_GIT_HOSTS` | `github.com,gitlab.com,bitbucket.org,codeberg.org` | Comma-separated additional Git HTTPS hosts permitted by the SSRF allowlist. |
| `DIAGRAMIN_LLM_URL` | Auto-detect (`127.0.0.1:11434`, `:11435`, `:1234`, `:8000`) | Loopback OpenAI-compatible `/v1` endpoint (`Ollama`, `llama.cpp`, `LM Studio`, `vLLM`). |
| `DIAGRAMIN_LLM_MODEL` | Auto-detect first loaded `/v1/models` ID | Specific local model identifier to request. |

---

## Defense-in-Depth Security & PQC Architecture

| Threat / Vector | DIAGRAMIN `v2.0.0` Enforcement |
| :--- | :--- |
| **Post-Quantum Secret Storage & Attestations** | NIST FIPS 203 **`ML-KEM-1024 + X25519`** -> `HKDF-SHA-384` -> **`AES-256-GCM`** vault encryption (`0600` atomic writes) and FIPS 204 **`ML-DSA-87 + Ed25519`** composite signatures. |
| **SQL Injection & Local DB Tampering** | 100% `?`-parameterized SQLite queries, `PRAGMA trusted_schema = OFF; PRAGMA cell_size_check = ON;`, and per-row domain-separated **`HMAC-SHA-384`** integrity tags (tampered rows fail closed). |
| **XSS (DOM, SVG, Mermaid, & Exports)** | Strict `Content-Security-Policy` (`default-src 'self'`, `script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), DOM `textContent` / SVG `createElementNS`, Mermaid `securityLevel: "strict"` + directive sanitizer, and nonce-CSP standalone HTML exports. |
| **Localhost Cross-Site CSRF & DoS** | `Origin` / `Sec-Fetch-Site` verification on all mutating `/api/*` endpoints, strict `Content-Length` byte caps (`256 KiB` JSON / `16 MiB` archives), and per-IP sliding-window rate limiting. |
| **SSRF, Git Option Injection & Zip Bombs** | Allowlisted HTTPS Git hosts with DNS A/AAAA resolution blocking loopback, `169.254.0.0/16` metadata, IPv4-mapped IPv6, and private CIDRs; `http.followRedirects=false`, `core.hooksPath=/dev/null`, `core.symlinks=false`; archive unpacker enforcing `25:1` ratio, `64 MiB` total size, `2,500` file count, and zero symlinks/`..` traversal. |
| **Per-Field Input Validation** | Rejects null/control characters (`0x00–0x1F`), `NaN`/`Infinity` coordinates, leading-dash Git refs, and secret files (`.env`, `.pem`, `.key`, SSH keys, inline tokens). |

### Run Verification & Security Attack Suite

```bash
.venv/bin/pytest -v
```

---

## License & Trademark Notice

Copyright 2026 **CROW Innovations**.

Licensed under the **Apache License, Version 2.0** (see [LICENSE](./LICENSE)). Redistribution and derivative works must retain the attribution and trademark reservation notices in [NOTICE](./NOTICE) pursuant to Sections 4 and 6 of the Apache License 2.0.
