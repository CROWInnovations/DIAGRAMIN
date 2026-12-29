# DIAGRAMIN

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-7C3AED.svg)](./LICENSE)
[![Version: 1.0.0](https://img.shields.io/badge/Version-1.0.0-9353F3.svg)](./VERSION)
[![Privacy: 100% Local](https://img.shields.io/badge/Privacy-100%25_Local_On--Premise-10B981.svg)](#security--zero-leakage-architecture)

**DIAGRAMIN** is a **100% local, private, on-premise interactive 3D repository architecture diagrammer and Mermaid Live Studio**.

Paste **any** public or private GitHub URL (`https://github.com/owner/repo` or `owner/repo`)—or point it at any local workspace directory—and DIAGRAMIN maps the codebase into an interactive 3D pastel architecture diagram with clickable source inspection and a built-in local Mermaid Live Editor **without ever granting a 3rd-party website access to your private repositories or tokens**.

![DIAGRAMIN 3D Architecture View](docs/screenshots/02-architecture-3d.png)

---

## Why DIAGRAMIN?

- **Zero 3rd-Party Cloud Leakage**: Clones, analyzes, and renders repositories 100% on your own machine. Ships a locally bundled `mermaid.min.js` (`securityLevel: "strict"`, strict `Content-Security-Policy: default-src 'self'`) with zero external CDN or telemetry calls.
- **Tactile 3D Pastel Architecture Maps**: Renders 3D shaded actor spheres, pastel domain containers, 3D beveled component cards with real repository file paths, and obstacle-aware rounded orthogonal connectors.
- **Click Any Card to Inspect Real Code**: Every card is strictly grounded in verified repository paths—clicking any component opens a floating 3D code & dependency drawer showing incoming/outgoing flows and line-numbered source code.
- **Local AI Powered (`127.0.0.1` Loopback)**: Automatically connects to any local OpenAI-compatible LLM server (`Ollama`, `llama.cpp` / `llama-server`, `LM Studio`, or `vLLM`) to design repo-specific domain groups, human titles, action-verb flows, and executive summaries—with instant `<300ms` deterministic multi-language AST fallback when running without a GPU.
- **Built-In Local Split-Pane Mermaid Live Studio**: Edit Mermaid diagrams side-by-side with instant real-time SVG preview, syntax checking, and a **`✦ AI Rewrite`** co-pilot bar—without ever sending proprietary diagrams to `mermaid.live`.
- **Post-Quantum Cryptography (PQC) Secret Vault & OPSEC Shield**:
  - Optional fine-grained GitHub Personal Access Tokens are sealed locally at rest using **NIST FIPS 203 `ML-KEM-768` + `X25519`** hybrid key encapsulation, **`HKDF-SHA-384`**, **`AES-256-GCM`**, and **FIPS 204 `ML-DSA-65` + `Ed25519`** composite signatures.
  - **OPSEC Secret Shield** automatically blocks `.env`, `.pem`, `.key`, `.pfx`, SSH keys, and vault files from ever being read, displayed, or sent to a local model prompt.

---

## Screenshots

### Home Omnibar Launcher (Any Public or Private GitHub Repo)
![DIAGRAMIN Home Omnibar](docs/screenshots/01-home-launcher.png)

### 100% Local Split-Pane Mermaid Live Studio + AI Co-Pilot
![DIAGRAMIN Local Mermaid Live Studio](docs/screenshots/03-local-mermaid-studio.png)

---

## Quick Start (Local Loopback Only)

DIAGRAMIN binds strictly to `127.0.0.1:8088` by default so it never broadcasts on your network unless you explicitly place it behind your own TLS reverse proxy.

```bash
git clone https://github.com/CROWInnovations/DIAGRAMIN.git
cd DIAGRAMIN
bash ./run-local.sh
```

Then open `http://127.0.0.1:8088/` in your local browser (or `http://127.0.0.1:8088/<owner>/<repo>`).

### Optional Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DIAGRAMIN_PORT` | `8088` | Local loopback port for `run-local.sh`. |
| `DIAGRAMIN_PROJECTS_ROOT` | `~/Projects` | Local workspace directory allowed for `local/<project>` scanning. |
| `DIAGRAMIN_LLM_URL` | Auto-detect (`127.0.0.1:11434`, `:11435`, `:1234`, `:8000`) | Loopback OpenAI-compatible `/v1` endpoint (`Ollama`, `llama.cpp`, `LM Studio`, `vLLM`). |
| `DIAGRAMIN_LLM_MODEL` | Auto-detect first loaded `/v1/models` ID | Specific local model identifier to request. |

---

## Supported Languages & Ecosystems

DIAGRAMIN's multi-language dependency analyzer extracts real imports, includes, manifests, and entrypoints across:
- **Python** (`AST` imports, relative packages, docstrings, `pyproject.toml`)
- **TypeScript / JavaScript** (`ES` imports, `require()`, React/Next.js routes, `fetch('/api/...')`)
- **C / C++ / Embedded** (`#include "..."`, `CMakeLists.txt`, `platformio.ini`, firmware entrypoints)
- **Go** (`go.mod`, package imports, `cmd/` & `internal/` layout)
- **Rust** (`Cargo.toml`, `mod` / `use crate::` tree)
- **C# / .NET & Java / Kotlin** (`.csproj` `ProjectReference`, `using` / `import` namespaces, controllers)
- **Shell, HTML/CSS, SQL & System Configs**

---

## Security & Zero-Leakage Architecture

1. **Strict Path & Symlink Containment**: Local workspace reads use `os.path.realpath()` containment and reject symlinks.
2. **Hardened Shallow Git Cloning**: GitHub fetches are pinned exclusively to `https://github.com/<owner>/<repo>.git` with strict regex validation (blocking `--upload-pack` option injection and SSRF), `-c core.symlinks=false`, `-c submodule.recurse=false`, and ephemeral header authentication so PATs never appear in `argv` or `.git/config`.
3. **Run Verification Suite**:
   ```bash
   .venv/bin/pytest -v
   ```

---

## License & Trademark Notice

Copyright 2026 **CROW Innovations**.

Licensed under the **Apache License, Version 2.0** (see [LICENSE](./LICENSE)). Redistribution and derivative works must retain the attribution and trademark reservation notices in [NOTICE](./NOTICE) pursuant to Sections 4 and 6 of the Apache License 2.0.
