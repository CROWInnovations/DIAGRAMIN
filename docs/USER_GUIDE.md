<p align="center">
  <img src="../static/img/diagramin-banner.png" alt="We Be Diagramin!" width="420" />
</p>

# DIAGRAMIN User Guide

Back to **[Main README](../README.md)** · See also **[CLI & Integrations](./CLI_AND_INTEGRATIONS.md)** · **[Security Architecture](./SECURITY.md)**

---

## 1. Opening a Repository

You can map a codebase in **four** ways from the Home Launcher (click **`⌕ Any Repo`** or the **"We Be Diagramin!"** logo in the top-left corner at any time):

1. **Public or Private Git URL**: Paste any `https://github.com/owner/repo`, `https://gitlab.com/group/project`, `https://bitbucket.org/team/repo`, or `https://codeberg.org/user/repo` URL (or shorthand `owner/repo` for GitHub) and click **`✦ Diagram Repo`**.
2. **Monorepo Subfolder**: Have a giant monorepo? Fill in the optional **`Subfolder`** box (for example, `packages/api` or `services/billing`) to map just that sub-project cleanly.
3. **Local Workspace Folder**: Click any chip under **Local Workspaces** (reads directly from your `DIAGRAMIN_PROJECTS_ROOT` directory—default `~/Projects`—without uploading or cloning anything).
4. **Offline `.zip` / `.tar.gz` Archive**: Click **`↑ Upload Archive`** to map an air-gapped archive up to `16 MiB` inside an isolated sandbox.

![Home Launcher](./screenshots/01-home-launcher.png)

> **Private Repositories:** If you are already signed into the official GitHub CLI (`gh auth login`), DIAGRAMIN can clone your private repositories locally out of the box. You can also seal a read-only Fine-Grained Personal Access Token inside **`Info ▾ -> PQC Vault`**.

---

## 2. Navigating the 3D Pastel Map & Code Drawer

- **Pan & Zoom**: Drag empty canvas space to pan, scroll your mouse wheel / trackpad to zoom, or use **`− / +`**, **`⛶ Fit`**, **`100%`**, and **`⤢`** (Fullscreen) in the top-right corner of the canvas.
- **Inspect Any Card**: Single-click any 3D component card to open the right-hand **Code & Flow Drawer**, showing:
  - Clickable **Incoming Flows** and **Outgoing Flows** chips.
  - Line-numbered source code (with `.env` files, private keys, and inline tokens automatically redacted by the OPSEC Shield).
  - A **Sticky Note** box (`Pin Note`) so you can attach plain-text review notes directly to cards.
- **3-Level Drill-Down (`System → Folder → File Symbols`)**:
  - Double-click any card—or click **`Drill ↘`** in the code drawer—to zoom inside a folder's modules or a source file's internal classes, structs, and functions!
  - Use the **`← System`** breadcrumb pill in the top header to step back out.

![Symbol Drill-Down View](./screenshots/05-symbol-drilldown-3d.png)

---

## 3. Switching Diagram Perspectives (`Views ▾`)

Open **`Views ▾`** to view the same repository from four angles:

1. **3D Pastel System Map** *(Default)* — Layered 3D actor spheres, domain trays, beveled cards, and rounded orthogonal connectors.
2. **Execution Sequence** — Step-by-step request/call sequence chart across entrypoints, core engines, and storage.
3. **Database & Models (ER)** — Entity-Relationship view of detected schemas, tables, dataclasses, and models.
4. **Deployment & Build** — Build scripts, containers (`Dockerfile`, `docker-compose`), runtime services, and config files.

![Sequence View](./screenshots/06-sequence-view.png)

### Drag-to-Pin Custom Layouts & Saved Views
- Click **`Pin Cards & Sticky Notes`** inside **`Views ▾`** (or hold `Shift + Drag` on any 3D card) to move cards anywhere you like.
- Type a name into **`Save view name...`** and click **`Save`** to store your custom positions and sticky notes in DIAGRAMIN's local tamper-checked SQLite database.

---

## 4. Architecture & Security Lenses (`Lenses ▾`)

Lenses layer instant visual intelligence onto your 3D cards without redrawing the graph:

- **Attack-Surface & Crypto (`Security`)**: Badges public API/CLI entrypoints (`ENTRY BOUNDARY`), shell/process execution (`PROCESS EXEC`), SQL/DB calls (`SQL / DB SINK`), and cryptography/auth guards (`CRYPTO / AUTH`).
- **Circular Deps & Hotspots (`Health`)**: Highlights circular import cycles (`CIRCULAR DEP`), heavily coupled hub modules (`HIGH COUPLING`), and isolated files.
- **Blast-Radius Simulator**: Click any card to highlight every upstream component that could be affected if you change that file (`IMPACT HOP 1`, `HOP 2`, ...).
- **End-to-End Flow Tracer**: Click any card to spotlight its full caller-to-callee chain while dimming unrelated cards.
- **SBOM & License Ledger**: Opens a searchable table of third-party packages parsed safely from `requirements.txt`, `pyproject.toml`, `package.json`, `Cargo.toml`, and `go.mod`, alongside the detected repository `LICENSE`.
- **Git Diff & Time-Travel**: Pick a base branch or tag (such as `v1.0.0` or `HEAD~1`) and click **`Highlight Changed Cards`** to badge `+ ADDED`, `~ MODIFIED`, and `- REMOVED` components.

![Security Lens & Guided Tour](./screenshots/04-security-lens-and-tour.png)

---

## 5. Guided Camera Tour (`▶ Tour`) & "Ask This Codebase" Q&A

- **`▶ Tour`**: Click the purple **`▶ Tour`** button in the top bar for a smooth camera fly-through of your codebase (`◀ Prev`, `Auto ▶`, `Next ▶`) with plain-English captions at each stop.
- **Ask This Codebase (`Info ▾`)**: Open **`Info ▾`**, type a question like *"Where are tokens validated?"*, and click **`Ask`**. Your local AI answers from real repo files and highlights the matching 3D cards on the canvas!

---

## 6. Local Mermaid Live Studio (`✎ Edit in Mermaid ↗`)

Click **`✎ Edit in Mermaid ↗`** to open the built-in split-pane Mermaid editor:
- Edit `.mmd` source on the left and watch the live `mermaid.min.js` preview update instantly on the right (`● VALID MERMAID`).
- Type an instruction into **`✦ AI Rewrite`** (e.g., *"Group data modules together and switch to LR layout"*) to let your local AI rewrite the Mermaid diagram privately.

![Local Mermaid Studio](./screenshots/03-local-mermaid-studio.png)

---

## 7. Exporting & Sharing (`↓ Export ▾`)

| Export Option | Output Format | Best For |
| :--- | :--- | :--- |
| **Download 3D PNG** | `.png` (2x Retina) | Slide decks, pull requests, and chat messages. |
| **Download Vector SVG** | `.svg` | Crisp infinitely-scalable docs and web pages. |
| **Interactive Offline HTML** | `.html` (single file) | Sending teammates an interactive pan/zoom/click map that opens offline in any browser. |
| **Full Onboarding Docs Pack** | `.zip` | Complete bundle with `ARCHITECTURE.md`, `SECURITY_AND_SBOM.md`, `diagram-3d.svg`, and `.mmd` files. |
| **Draw.io Editable Diagram** | `.drawio` | Drag-and-drop editing in diagrams.net / Draw.io Desktop. |
| **Excalidraw Whiteboard** | `.excalidraw` | Sketch-style collaborative whiteboarding in Excalidraw. |
| **Download Mermaid / Markdown** | `.mmd` / `.md` | Dropping straight into GitHub or GitLab Markdown docs. |
| **PQC Signed Attestation** | `.json` | Tamper-evident `ML-DSA-87 + Ed25519` signed architecture & SBOM snapshot. |
