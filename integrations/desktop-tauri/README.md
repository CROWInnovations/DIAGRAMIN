# DIAGRAMIN Native Desktop Wrapper (Tauri v2)

`tauri.conf.json` packages DIAGRAMIN `v2.0.0` as an offline-capable Linux (`.AppImage` / `.deb`), Windows (`.msi`), or macOS (`.app`) desktop window backed strictly by your local `127.0.0.1:8088` Python sidecar—with zero external network bindings and a locked Tauri Content Security Policy.

## Running Locally with Tauri CLI

1. Start the local loopback engine:
   ```bash
   bash ../../run-local.sh
   ```
2. Launch the Tauri v2 desktop window from a standard Tauri Rust shell pointed at `tauri.conf.json`:
   ```bash
   cargo tauri dev --config ./tauri.conf.json
   ```
