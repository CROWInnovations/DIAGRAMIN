# Changelog

All notable changes to **DIAGRAMIN** are documented in this file.

## [2.0.2] - 2026-12-29

### Added
- **Streamlined Beginner-Friendly `README.md`, Dedicated Guides & Expanded Example Gallery**: Reorganized `README.md` into an easy-to-follow visual walkthrough with 6 showcase screenshots (including 3-level symbol drill-down `05-symbol-drilldown-3d.png` and Execution Sequence perspective `06-sequence-view.png`), an exported 3D vector SVG example (`docs/examples/sentinel-mesh-3d.svg`), a plain-English Toolbar Cheat Sheet, and dedicated guides in `docs/USER_GUIDE.md`, `docs/CLI_AND_INTEGRATIONS.md`, and `docs/SECURITY.md`.

## [2.0.1] - 2026-12-29

### Added
- **"We Be Diagramin!" Mascot Banner & Playful Sticker Theme Polish**: Added the metadata-sanitized die-cut mascot banner (`static/img/diagramin-banner.png`) to the Home launcher, top-left studio header, and `README.md`, paired with logo-matched pastel lilac/mint/peach 3D card tones, warm sticker-cream canvas tint, deep-plum + electric-violet 3D action pills, die-cut sticker rim on the Home card, tricolor badge accent, and matching `</>` SVG favicon.

## [2.0.0] - 2026-12-29

### Added
- **3-Level Interactive Drill-Down (`System → Directory → File Symbols`)**: Compiler-grade `tree-sitter` (`Python`, `JavaScript/TypeScript`, `Go`, `Rust`, `C`, `C++`) + Python `AST` symbol & intra-file call-graph parser (`POST /api/drilldown`) with interactive breadcrumb navigation.
- **Multi-Perspective Diagram Engine (`Views ▾`)**: Instant switching between the **3D Pastel System Map**, **Execution Sequence Diagram**, **Database & Model ER Diagram**, and **Deployment & Build Topology**, plus drag-to-pin custom 3D card layouts, sticky notes, and SQLite saved views (`/api/views`).
- **Interactive Architecture & Security Lenses (`Lenses ▾`)**:
  - **Attack-Surface & Trust-Boundary Security Lens** (`ENTRY BOUNDARY`, `PROCESS EXEC`, `SQL / DB SINK`, `CRYPTO / AUTH`).
  - **Code-Health & Tarjan `O(V+E)` Circular-Dependency Heatmap** (`CIRCULAR DEP`, `HIGH COUPLING`, isolated modules).
  - **End-to-End Flow Tracer** and **Upstream "Blast Radius" Impact Simulator** (`IMPACT HOP 1..N`).
  - **Git Branch / Tag / Commit Architecture Diff & Time-Travel Selector** (`+ ADDED`, `~ MODIFIED`, `- REMOVED` via `/api/git/refs` and `/api/git/diff`).
  - **Inert Lockfile & Manifest SBOM + License Compliance Ledger** (`requirements.txt`, `pyproject.toml`, `package.json`, `Cargo.toml`, `go.mod`, `LICENSE`).
- **Animated Guided Camera Tour (`▶ Tour`)**: Smooth automated pan-and-zoom walkthrough across entrypoints, core engines, and storage layers—100% local replacement for cloud video generators.
- **"Ask This Codebase" Grounded Local AI Visual Q&A (`POST /api/qa`)**: Answers architecture questions strictly grounded in verified repository files and highlights cited 3D component cards on the canvas.
- **Expanded Export & Attestation Suite (`↓ Export ▾`)**: High-DPI PNG, 3D Vector SVG, Single-File Offline Interactive `.html` (nonce-CSP), 1-Click Onboarding Docs `.zip` (`ARCHITECTURE.md`, `SECURITY_AND_SBOM.md`, `diagram-3d.svg`, `.mmd` suite), Editable Draw.io (`.drawio`), Editable Excalidraw (`.excalidraw`), and PQC-Signed Architecture & SBOM Attestation Bundles (`.json`).
- **Multi-Host Git, Monorepo Subpath Scoping & Air-Gapped Archive Sandbox**: Supports `github.com`, `gitlab.com`, `bitbucket.org`, `codeberg.org`, and allowlisted enterprise Git hosts, monorepo `--subpath` scoping, and zip-bomb/symlink-hardened `.zip`/`.tar.gz` uploads (`POST /api/upload-archive`).
- **Headless CLI, Pre-Commit Hook, VS Code Extension & Tauri Desktop Config**: Added `python3 -m app.cli` (`diagramin map`, `verify-attestation`, `install-hook`), `integrations/vscode-diagramin/`, and `integrations/desktop-tauri/`.

### Security
- **Upgraded PQC Vault & Attestations to NIST CNSA 2.0 Category 5**: `ML-KEM-1024 + X25519` hybrid key encapsulation (`HKDF-SHA-384` -> `AES-256-GCM`) and `ML-DSA-87 + Ed25519` composite signatures (backward-compatible with `v1.0.0` `ML-KEM-768` / `ML-DSA-65` envelopes).
- **Comprehensive Application & Database Attack Hardening**: Added `HMAC-SHA-384` SQLite row tamper authentication (`PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON;`), strict per-field Pydantic/regex/control-char/finite-float validation, Mermaid/SVG/HTML/XML XSS sanitization, localhost cross-origin CSRF protection, DNS-resolving SSRF IP blocks (`127.0.0.0/8`, `169.254.0.0/16`, IPv4-mapped IPv6, private CIDRs, `http.followRedirects=false`), per-IP sliding rate limiting, and `X-Frame-Options: DENY` + strict `Content-Security-Policy`.

## [1.0.0] - 2026-12-29

### Added
- **100% Local Private 3D Architecture Studio**: Interactive 3D pastel SVG architecture renderer (`static/diagram3d.js`) featuring shaded 3D actor spheres, domain trays, beveled component cards, and obstacle-aware rounded orthogonal connectors.
- **Multi-Language Repository Analyzer & GitHub Cloner**: Supports any public or private GitHub repository (`https://github.com/<owner>/<repo>` or `<owner>/<repo>`) and local workspace directories across Python, C/C++, TypeScript/JavaScript, Go, Rust, C#, Java/Kotlin, Shell, HTML/CSS, and SQL.
- **Local OpenAI-Compatible LLM Architect (`127.0.0.1`)**: Automatic discovery of local `llama.cpp`, `Ollama`, `LM Studio`, or `vLLM` endpoints on loopback (`127.0.0.1`) for grounded 3D scene generation, executive architecture summaries, and custom diagram focus instructions.
- **100% Local Split-Pane Mermaid Live Studio**: Built-in live Mermaid editor (`static/vendor/mermaid.min.js`, `securityLevel: "strict"`) with real-time SVG preview, syntax validation, and local AI Mermaid rewrite co-pilot (`POST /api/mermaid/ai-edit`) — zero calls to `mermaid.live` or external CDNs.
- **Post-Quantum Cryptography (PQC) Hybrid Secret Vault**: Seals optional GitHub Personal Access Tokens locally at rest using NIST FIPS 203 `ML-KEM-768` + `X25519` hybrid KEM, `HKDF-SHA-384`, `AES-256-GCM`, and FIPS 204 `ML-DSA-65` + `Ed25519` composite signatures, paired with an automatic OPSEC Secret Shield that redacts `.env` and key files.
