# Headless CLI, Git Hook, VS Code & Desktop Integrations

Back to **[Main README](../README.md)** · See also **[User Guide](./USER_GUIDE.md)** · **[Security Architecture](./SECURITY.md)**

---

## 1. Headless Command-Line Interface (`app.cli`)

You can generate 3D vector SVGs, `ARCHITECTURE.md` files, Draw.io diagrams, Excalidraw whiteboards, standalone interactive HTML viewers, and Post-Quantum signed attestations straight from your terminal or CI pipeline—no browser required!

### Map Any Local Folder or Git Repository

```bash
.venv/bin/python -m app.cli map /path/to/your-repo \
  --svg ./diagram-3d.svg \
  --markdown ./ARCHITECTURE.md \
  --mermaid ./architecture.mmd \
  --drawio ./architecture.drawio \
  --excalidraw ./architecture.excalidraw \
  --html ./architecture-interactive.html \
  --attestation ./architecture.pqc.json
```

### Example Exported 3D Vector SVG (`--svg`)

<p align="center">
  <img src="./examples/sentinel-mesh-3d.svg" alt="CLI Exported 3D Vector SVG Example" width="820" />
</p>

### Scope a Monorepo Subfolder or Specific Branch

```bash
.venv/bin/python -m app.cli map https://github.com/pallets/click \
  --branch main \
  --subpath src/click \
  --svg ./click-core.svg
```

### Verify a PQC-Signed Architecture Attestation Bundle

```bash
.venv/bin/python -m app.cli verify-attestation ./architecture.pqc.json
# Outputs: {"valid": true, "sig_alg": "ML-DSA-87+Ed25519"} (exits 0 on valid, 1 if tampered)
```

---

## 2. Automatic Git Pre-Commit Hook (`install-hook`)

Want your repository's `docs/architecture/diagram-3d.svg` and `docs/architecture/ARCHITECTURE.md` to stay automatically updated every time you commit?

```bash
.venv/bin/python -m app.cli install-hook /path/to/your-git-repo --docs-dir docs/architecture
```

This installs a safe, shell-injection-free `.git/hooks/pre-commit` script that refreshes both files locally before each commit.

---

## 3. VS Code / Cursor / VSCodium Extension

Located in [`integrations/vscode-diagramin/`](../integrations/vscode-diagramin/):

1. Start DIAGRAMIN locally (`bash ./run-local.sh`).
2. Open [`integrations/vscode-diagramin/`](../integrations/vscode-diagramin/) in VS Code, Cursor, or VSCodium (or symlink/copy it into `~/.vscode/extensions/vscode-diagramin-2.0.2`).
3. Run **`DIAGRAMIN: Open Local 3D Architecture Studio`** from the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`).

> **Privacy Guard:** The extension enforces a strict nonce-locked Webview Content Security Policy and refuses to connect to any non-loopback URL outside `127.0.0.1` / `localhost`.

---

## 4. Native Desktop Window Wrapper (Tauri v2)

Located in [`integrations/desktop-tauri/`](../integrations/desktop-tauri/):

- [`tauri.conf.json`](../integrations/desktop-tauri/tauri.conf.json) configures an offline-capable Linux, Windows, or macOS desktop window locked strictly to `http://127.0.0.1:8088` with a hardened Tauri Content Security Policy.
- See [`integrations/desktop-tauri/README.md`](../integrations/desktop-tauri/README.md) for local launch steps.
