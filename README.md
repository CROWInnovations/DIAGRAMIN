<p align="center">
  <img src="static/img/diagramin-banner.png" alt="We Be Diagramin! — DIAGRAMIN Mascot Banner" width="540" />
</p>

<h1 align="center">DIAGRAMIN</h1>

<p align="center">
  <strong>Turn any Git repository or local project folder into an interactive 3D architecture map — 100% on your own computer.</strong>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-7C3AED.svg" alt="License: Apache-2.0" /></a>
  <a href="./VERSION"><img src="https://img.shields.io/badge/Version-2.0.2-9353F3.svg" alt="Version: 2.0.2" /></a>
  <a href="./docs/SECURITY.md"><img src="https://img.shields.io/badge/Privacy-100%25_Local_Zero_Cloud-10B981.svg" alt="100% Local" /></a>
  <a href="./docs/SECURITY.md"><img src="https://img.shields.io/badge/Vault-Post--Quantum_Secured-4F46E5.svg" alt="Post-Quantum Secured" /></a>
</p>

<p align="center">
  <a href="#quick-start-3-commands">Quick Start</a> ·
  <a href="#visual-tour--example-images">Example Images</a> ·
  <a href="#toolbar-cheat-sheet">Toolbar Guide</a> ·
  <a href="./docs/USER_GUIDE.md">Full User Guide</a> ·
  <a href="./docs/CLI_AND_INTEGRATIONS.md">CLI &amp; VS Code</a> ·
  <a href="./docs/SECURITY.md">Security</a>
</p>

---

![DIAGRAMIN 3D Architecture Map and Code Drawer](docs/screenshots/02-architecture-3d.png)

## What Is DIAGRAMIN?

Online diagram websites look nice, **until they ask for access to your private repositories**.

**DIAGRAMIN** (*"We Be Diagramin!"*) gives you the same clean 3D pastel architecture maps, live Mermaid editor, and guided walkthroughs **entirely on your own machine (`127.0.0.1`)**:

- **Zero Cloud Uploads**: Your source code, private repos, and tokens never leave your computer.
- **Works on Any Repo**: Paste any **GitHub, GitLab, Bitbucket, or Codeberg** URL, pick a **local folder**, scope a **monorepo subfolder**, or drop in an offline **`.zip` / `.tar.gz`** archive.
- **Click Any Card to Read Real Code**: Click a component to view its incoming/outgoing connections and source code, or click **`Drill ↘`** to zoom inside a file's classes and functions.
- **Local AI Optional**: Automatically connects to local AI (`Ollama`, `llama.cpp`, `LM Studio`, `vLLM`) if you have one running—and falls back to an **instant `< 1 second` multi-language code scan** with zero GPU required.

---

## Quick Start (3 Commands)

> **Requirements:** Python `3.11+` and `git` on Linux, macOS, or WSL2. (`run-local.sh` creates an isolated `.venv` and installs dependencies automatically on first run.)

```bash
git clone https://github.com/CROWInnovations/DIAGRAMIN.git
cd DIAGRAMIN
bash ./run-local.sh
```

Now open **`http://127.0.0.1:8088/`** in your browser!

*(By default, DIAGRAMIN listens **only** on `127.0.0.1` so nothing is broadcast on your network.)*

---

## Visual Tour & Example Images

### 1. Paste Any Repo URL, Subfolder, or Offline `.zip` Archive
Open the Home screen, paste any `https://github.com/owner/repo` (or `owner/repo`), optionally filter to a single monorepo subfolder, or click **`↑ Upload Archive`** for offline codebases:

![Home Launcher Example](docs/screenshots/01-home-launcher.png)

---

### 2. Explore the 3D Map & Click Any Card to Inspect Source Code
Every 3D card maps to a real file or folder in the repository. Click any card to open its incoming/outgoing dependencies, pin a sticky note, or read line-numbered source code:

![3D Architecture Map and Code Inspector Example](docs/screenshots/02-architecture-3d.png)

---

### 3. Zoom Inside Any File (`Drill ↘`) to See Its Classes & Functions
Want to look deeper? Double-click any card (or press **`Drill ↘`** in the code drawer) to generate a 3D map of the classes, structs, and functions inside that file—and use the **`← System`** breadcrumb at the top to jump right back out:

![File Symbol Drill-Down Example](docs/screenshots/05-symbol-drilldown-3d.png)

---

### 4. Turn On Smart Lenses & Take an Animated Guided `▶ Tour`
Open **`Lenses ▾`** to badge entry points, database/command sinks, circular imports, or Git branch changes right on the 3D cards—or click the purple **`▶ Tour`** button for an automated camera walkthrough:

![Security Lens and Guided Camera Tour Example](docs/screenshots/04-security-lens-and-tour.png)

---

### 5. Switch Diagram Perspectives (`Views ▾`: 3D, Sequence, Database ER & Deployment)
Need a sequence chart or database diagram from the exact same repo? Open **`Views ▾`** to switch between the **3D Pastel System Map**, **Execution Sequence**, **Database & Models (ER)**, and **Deployment & Build** views:

![Execution Sequence Diagram View Example](docs/screenshots/06-sequence-view.png)

---

### 6. Edit Live in the 100% Local Split-Pane Mermaid Studio
Click **`✎ Edit in Mermaid ↗`** to tweak the diagram side-by-side with instant preview—or type a plain-English request into **`✦ AI Rewrite`** without ever sending proprietary diagrams to `mermaid.live`:

![Local Split-Pane Mermaid Live Studio Example](docs/screenshots/03-local-mermaid-studio.png)

---

### 7. Example Vector SVG Export (`↓ Export ▾` or Headless CLI)
DIAGRAMIN exports crisp **2x Retina PNGs**, **3D Vector SVGs**, **Single-File Offline Interactive `.html`**, **Draw.io (`.drawio`)**, **Excalidraw (`.excalidraw`)**, and **1-Click Onboarding Docs `.zip` packs**. Here is a real 3D vector `.svg` exported directly by DIAGRAMIN:

<p align="center">
  <img src="docs/examples/sentinel-mesh-3d.svg" alt="Example Exported 3D Vector SVG Diagram" width="880" />
</p>

---

## Toolbar Cheat Sheet

| Top Bar Button | What It Does |
| :--- | :--- |
| **`⌕ Any Repo`** (or Mascot Logo) | Opens the Home screen so you can paste a new Git URL, pick a local workspace, or upload a `.zip`/`.tar.gz`. |
| **`Views ▾`** | Switches between **3D System Map**, **Execution Sequence**, **Database ER**, and **Deployment** diagrams, plus lets you drag-to-pin cards and save custom layouts. |
| **`Lenses ▾`** | Highlights **Security Attack Surface**, **Circular Imports & Hotspots**, **Blast Radius**, **End-to-End Flow Paths**, **Git Branch/Tag Diffs**, and the **SBOM Package & License Table**. |
| **`Info ▾`** | Shows repo stats, lets you **Ask This Codebase** questions with your local AI, manages your optional encrypted GitHub token, and toggles **Pastel 3D / Midnight 3D** themes. |
| **`↓ Export ▾`** | Downloads `.png`, `.svg`, 1-file interactive `.html`, full onboarding `.zip`, `.drawio`, `.excalidraw`, `.mmd`, `.md`, or a signed attestation `.json`. |
| **`✎ Edit in Mermaid ↗`** | Opens the built-in local split-pane Mermaid code editor and live preview. |
| **`▶ Tour`** | Flies the camera step-by-step from user entry points through core services and data storage. |
| **`↻ Regenerate ▾`** | Re-runs mapping with a custom focus prompt, your local AI, or an instant 0-GPU code scan. |

---

## Supported Languages

Works out of the box across **Python**, **TypeScript / JavaScript**, **Go**, **Rust**, **C / C++**, **C# / .NET**, **Java / Kotlin**, **Shell**, **HTML / CSS**, **SQL**, and **Docker / Config** projects.

---

## Optional Settings & Local AI

DIAGRAMIN works immediately with **zero configuration**. If you run a local AI model (`Ollama`, `llama.cpp` / `llama-server`, `LM Studio`, or `vLLM`), DIAGRAMIN auto-detects it on `127.0.0.1` to write richer summaries, custom diagram focus views, and codebase Q&A answers.

| Environment Variable | Default | Purpose |
| :--- | :--- | :--- |
| `DIAGRAMIN_PORT` | `8088` | Local `127.0.0.1` port used by `run-local.sh`. |
| `DIAGRAMIN_PROJECTS_ROOT` | `~/Projects` | Local parent folder shown under **Local Workspaces**. |
| `DIAGRAMIN_LLM_URL` | Auto-detect (`127.0.0.1:11434`, `:11435`, `:1234`, `:8000`) | Local OpenAI-compatible `/v1` server URL. |
| `DIAGRAMIN_LLM_MODEL` | First loaded `/v1/models` model | Specific local model name to use. |
| `DIAGRAMIN_ALLOWED_GIT_HOSTS` | `github.com,gitlab.com,bitbucket.org,codeberg.org` | Extra self-hosted HTTPS Git domains allowed for cloning. |

---

## Documentation & Guides

- **[User Guide (`docs/USER_GUIDE.md`)](./docs/USER_GUIDE.md)** — Easy walkthrough of every view, lens, drill-down, saved layout, and export format.
- **[CLI, Pre-Commit Hook, VS Code & Desktop Guide (`docs/CLI_AND_INTEGRATIONS.md`)](./docs/CLI_AND_INTEGRATIONS.md)** — Generate diagrams from the terminal, automate `ARCHITECTURE.md` on commits, or run inside VS Code / Tauri.
- **[Security & Privacy Architecture (`docs/SECURITY.md`)](./docs/SECURITY.md)** — How DIAGRAMIN protects your private repos, encrypts tokens with Post-Quantum Cryptography, and blocks XSS, SQL injection, CSRF, SSRF, and archive attacks.
- **[Changelog (`CHANGELOG.md`)](./CHANGELOG.md)** — Release history.

### Run the Automated Verification & Security Test Suite

```bash
.venv/bin/pytest -v
```

---

## License & Attribution

Copyright 2026 **CROW Innovations**.

Licensed under the **Apache License, Version 2.0** (see [LICENSE](./LICENSE)). Redistribution and derivative works must retain the attribution and trademark reservation notices in [NOTICE](./NOTICE) pursuant to Sections 4 and 6 of the Apache License 2.0.
