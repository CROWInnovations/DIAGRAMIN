#!/usr/bin/env bash
# Copyright 2026 CROW Innovations
# SPDX-License-Identifier: Apache-2.0
# Launches DIAGRAMIN strictly on local loopback (127.0.0.1:8088) — never exposed on 0.0.0.0.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

HOST="127.0.0.1"
PORT="${DIAGRAMIN_PORT:-8088}"

if [[ ! -x ".venv/bin/uvicorn" ]]; then
  echo "[DIAGRAMIN] Creating isolated Python virtual environment (.venv)..."
  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip -q
  .venv/bin/pip install -r requirements.txt -q
fi

echo "[DIAGRAMIN] Starting strictly on local loopback http://${HOST}:${PORT}/ (Ctrl+C to stop)"
exec .venv/bin/uvicorn app.server:app --host "$HOST" --port "$PORT" --workers 1
