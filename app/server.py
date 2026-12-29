# Copyright 2026 CROW Innovations
# SPDX-License-Identifier: Apache-2.0
"""DIAGRAMIN v2.0.1 FastAPI Backend (`127.0.0.1:8088` local loopback by default).

Security Hardening:
- Strict per-field Pydantic + regex/range/control-char validation (`app/security.py`).
- Cross-site localhost CSRF/Origin verification on all mutating endpoints.
- Request payload byte caps (16 MiB archive uploads, 256 KiB JSON requests) + per-IP rate limiting.
- 100% parameterized SQLite queries (`PRAGMA trusted_schema = OFF`) + HMAC-SHA-384 row integrity MACs.
- Strict Content-Security-Policy (`frame-ancestors 'none'`, `object-src 'none'`, `script-src 'self'`).
- NIST CNSA 2.0 (`ML-KEM-1024 + X25519`, `ML-DSA-87 + Ed25519`, `AES-256-GCM`) vault & attestations.
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import re
import sqlite3
import time
import zipfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from . import __version__
from .analyzer import RepoArchitectureAnalyzer
from .crypto_vault import PqcVault
from .deep_inspector import (
    TS_LANGUAGES,
    export_drawio_xml,
    export_excalidraw_json,
    export_standalone_html,
    inspect_directory_scene,
    inspect_file_symbols,
    render_3d_svg_python,
    sanitize_svg_markup,
)
from .ingestor import RepoIngestor
from .llm_architect import LocalLlmArchitect
from .security import (
    MAX_ARCHIVE_COMPRESSED_BYTES,
    STRICT_HOST_RE,
    STRICT_NODE_ID_RE,
    SlidingRateLimiter,
    reject_control_chars,
    sanitize_mermaid_block,
    validate_finite_coord,
    validate_git_ref,
    validate_plain_note,
    validate_subpath,
    validate_view_name,
    verify_same_origin_request,
)

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = Path(
    os.environ.get("DIAGRAMIN_DATA_DIR", str(BASE_DIR / "data"))
).resolve()
PROJECTS_ROOT = Path(
    os.environ.get("DIAGRAMIN_PROJECTS_ROOT", str(Path.home() / "Projects"))
).resolve()

MAX_JSON_BODY_BYTES = 256 * 1024  # 256 KiB


class DiagramCacheStore:
    """Hardened parameterized SQLite WAL store with HMAC-SHA-384 row tamper detection."""

    def __init__(self, db_path: Path, vault: PqcVault) -> None:
        self.db_path = db_path
        self.vault = vault
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA trusted_schema=OFF;")
        conn.execute("PRAGMA cell_size_check=ON;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS diagrams (
                    cache_key TEXT PRIMARY KEY,
                    slug TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    source TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    custom_prompt TEXT NOT NULL,
                    commit_hash TEXT NOT NULL,
                    total_files INTEGER NOT NULL,
                    total_lines INTEGER NOT NULL,
                    diagram_nodes INTEGER NOT NULL,
                    summary TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    row_hmac TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS saved_views (
                    view_id TEXT PRIMARY KEY,
                    repo_slug TEXT NOT NULL,
                    view_name TEXT NOT NULL,
                    positions_json TEXT NOT NULL,
                    notes_json TEXT NOT NULL,
                    row_hmac TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_saved_views_slug ON saved_views(repo_slug);"
            )
            conn.commit()

    def make_key(
        self,
        slug: str,
        direction: str,
        custom_prompt: str,
        layer_filter: list[str] | None,
        use_llm: bool,
    ) -> str:
        layers_key = ",".join(sorted(layer_filter)) if layer_filter else "all"
        mode_key = "llm" if use_llm else "ast"
        return f"{slug}|{direction}|{mode_key}|{layers_key}|{custom_prompt.strip().lower()[:180]}"

    def get(self, cache_key: str, commit_hash: str = "") -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT commit_hash, payload_json, row_hmac, updated_at FROM diagrams WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            if commit_hash and row["commit_hash"] and row["commit_hash"] != commit_hash:
                return None
            payload_str = str(row["payload_json"])
            if not self.vault.verify_row_hmac("diagrams", cache_key, payload_str, str(row["row_hmac"])):
                # Fail closed and evict tampered row
                conn.execute("DELETE FROM diagrams WHERE cache_key = ?", (cache_key,))
                conn.commit()
                return None
            data = json.loads(payload_str)
            data["cached"] = True
            data["cached_at"] = int(row["updated_at"])
            return data

    def put(self, cache_key: str, payload: dict[str, Any]) -> None:
        repo = payload["repo"]
        stats = payload["stats"]
        now = int(time.time())
        payload_str = json.dumps(payload, ensure_ascii=False)
        mac = self.vault.compute_row_hmac("diagrams", cache_key, payload_str)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO diagrams (
                    cache_key, slug, display_name, source, direction, custom_prompt,
                    commit_hash, total_files, total_lines, diagram_nodes, summary,
                    payload_json, row_hmac, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    commit_hash = excluded.commit_hash,
                    total_files = excluded.total_files,
                    total_lines = excluded.total_lines,
                    diagram_nodes = excluded.diagram_nodes,
                    summary = excluded.summary,
                    payload_json = excluded.payload_json,
                    row_hmac = excluded.row_hmac,
                    updated_at = excluded.updated_at
                """,
                (
                    cache_key,
                    repo["slug"],
                    repo["display_name"],
                    repo["source"],
                    payload["direction"],
                    payload.get("custom_prompt", ""),
                    repo.get("commit_hash", ""),
                    int(stats.get("total_files", 0)),
                    int(stats.get("total_lines", 0)),
                    int(stats.get("diagram_nodes", 0)),
                    payload.get("summary", ""),
                    payload_str,
                    mac,
                    now,
                ),
            )
            conn.commit()

    def save_view(
        self,
        repo_slug: str,
        view_name: str,
        positions: dict[str, dict[str, float]],
        notes: dict[str, str],
    ) -> dict[str, Any]:
        clean_slug = reject_control_chars(repo_slug, "repo_slug", 180).strip()
        clean_name = validate_view_name(view_name)
        view_id = f"{clean_slug}::{clean_name.lower()}"
        pos_str = json.dumps(positions, sort_keys=True, separators=(",", ":"))
        notes_str = json.dumps(notes, sort_keys=True, separators=(",", ":"))
        mac = self.vault.compute_row_hmac("saved_views", view_id, f"{pos_str}|{notes_str}")
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO saved_views (view_id, repo_slug, view_name, positions_json, notes_json, row_hmac, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(view_id) DO UPDATE SET
                    positions_json = excluded.positions_json,
                    notes_json = excluded.notes_json,
                    row_hmac = excluded.row_hmac,
                    updated_at = excluded.updated_at
                """,
                (view_id, clean_slug, clean_name, pos_str, notes_str, mac, now),
            )
            conn.commit()
        return {
            "view_id": view_id,
            "repo_slug": clean_slug,
            "view_name": clean_name,
            "positions": positions,
            "notes": notes,
            "updated_at": now,
        }

    def list_views(self, repo_slug: str) -> list[dict[str, Any]]:
        clean_slug = reject_control_chars(repo_slug, "repo_slug", 180).strip()
        out: list[dict[str, Any]] = []
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT view_id, repo_slug, view_name, positions_json, notes_json, row_hmac, updated_at
                FROM saved_views WHERE repo_slug = ? ORDER BY updated_at DESC LIMIT 30
                """,
                (clean_slug,),
            ).fetchall()
            for r in rows:
                vid = str(r["view_id"])
                p_str = str(r["positions_json"])
                n_str = str(r["notes_json"])
                if not self.vault.verify_row_hmac("saved_views", vid, f"{p_str}|{n_str}", str(r["row_hmac"])):
                    continue
                out.append(
                    {
                        "view_id": vid,
                        "repo_slug": str(r["repo_slug"]),
                        "view_name": str(r["view_name"]),
                        "positions": json.loads(p_str),
                        "notes": json.loads(n_str),
                        "updated_at": int(r["updated_at"]),
                    }
                )
        return out

    def delete_view(self, view_id: str) -> bool:
        clean_id = reject_control_chars(view_id, "view_id", 260).strip()
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM saved_views WHERE view_id = ?", (clean_id,))
            conn.commit()
            return cur.rowcount > 0


# ---------------------------------------------------------------------------
# Strict Validated Request Schemas
# ---------------------------------------------------------------------------
class AnalyzeRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=320)
    source_mode: str = Field(default="auto", pattern="^(auto|local|github|git|archive)$")
    branch: str = Field(default="", max_length=120)
    subpath: str = Field(default="", max_length=240)
    direction: str = Field(default="TD", pattern="^(TD|LR|td|lr)$")
    use_llm: bool = Field(default=True)
    custom_prompt: str = Field(default="", max_length=500)
    layer_filter: list[str] | None = Field(default=None, max_length=12)
    force_refresh: bool = Field(default=False)

    @field_validator("target", "custom_prompt")
    @classmethod
    def _no_ctrl(cls, v: str, info: Any) -> str:
        return reject_control_chars(v, info.field_name, max_len=500)

    @field_validator("branch")
    @classmethod
    def _val_branch(cls, v: str) -> str:
        return validate_git_ref(v, allow_empty=True)

    @field_validator("subpath")
    @classmethod
    def _val_subpath(cls, v: str) -> str:
        return validate_subpath(v)


class FileInspectRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=320)
    source_mode: str = Field(default="auto", pattern="^(auto|local|github|git|archive)$")
    branch: str = Field(default="", max_length=120)
    subpath: str = Field(default="", max_length=240)
    path: str = Field(default="", max_length=400)

    @field_validator("target", "path")
    @classmethod
    def _no_ctrl(cls, v: str, info: Any) -> str:
        return reject_control_chars(v, info.field_name, max_len=400)

    @field_validator("branch")
    @classmethod
    def _val_branch(cls, v: str) -> str:
        return validate_git_ref(v, allow_empty=True)

    @field_validator("subpath")
    @classmethod
    def _val_subpath(cls, v: str) -> str:
        return validate_subpath(v)


class DrilldownRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=320)
    source_mode: str = Field(default="auto", pattern="^(auto|local|github|git|archive)$")
    branch: str = Field(default="", max_length=120)
    subpath: str = Field(default="", max_length=240)
    path: str = Field(..., min_length=1, max_length=400)
    kind: str = Field(default="file", pattern="^(file|dir)$")

    @field_validator("target", "path")
    @classmethod
    def _no_ctrl(cls, v: str, info: Any) -> str:
        return reject_control_chars(v, info.field_name, max_len=400)

    @field_validator("branch")
    @classmethod
    def _val_branch(cls, v: str) -> str:
        return validate_git_ref(v, allow_empty=True)

    @field_validator("subpath")
    @classmethod
    def _val_subpath(cls, v: str) -> str:
        return validate_subpath(v)


class GitRefsRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=320)
    source_mode: str = Field(default="auto", pattern="^(auto|local|github|git|archive)$")
    branch: str = Field(default="", max_length=120)
    subpath: str = Field(default="", max_length=240)

    @field_validator("target")
    @classmethod
    def _no_ctrl(cls, v: str) -> str:
        return reject_control_chars(v, "target", max_len=320)

    @field_validator("branch")
    @classmethod
    def _val_branch(cls, v: str) -> str:
        return validate_git_ref(v, allow_empty=True)

    @field_validator("subpath")
    @classmethod
    def _val_subpath(cls, v: str) -> str:
        return validate_subpath(v)


class GitDiffRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=320)
    source_mode: str = Field(default="auto", pattern="^(auto|local|github|git|archive)$")
    subpath: str = Field(default="", max_length=240)
    base_ref: str = Field(..., min_length=1, max_length=120)
    head_ref: str = Field(default="HEAD", min_length=1, max_length=120)

    @field_validator("target")
    @classmethod
    def _no_ctrl(cls, v: str) -> str:
        return reject_control_chars(v, "target", max_len=320)

    @field_validator("subpath")
    @classmethod
    def _val_subpath(cls, v: str) -> str:
        return validate_subpath(v)

    @field_validator("base_ref", "head_ref")
    @classmethod
    def _val_ref(cls, v: str) -> str:
        return validate_git_ref(v, allow_empty=False)


class RepoQaRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=320)
    source_mode: str = Field(default="auto", pattern="^(auto|local|github|git|archive)$")
    branch: str = Field(default="", max_length=120)
    subpath: str = Field(default="", max_length=240)
    question: str = Field(..., min_length=2, max_length=500)

    @field_validator("target")
    @classmethod
    def _no_ctrl_target(cls, v: str) -> str:
        return reject_control_chars(v, "target", max_len=320)

    @field_validator("branch")
    @classmethod
    def _val_branch(cls, v: str) -> str:
        return validate_git_ref(v, allow_empty=True)

    @field_validator("subpath")
    @classmethod
    def _val_subpath(cls, v: str) -> str:
        return validate_subpath(v)

    @field_validator("question")
    @classmethod
    def _val_q(cls, v: str) -> str:
        cleaned = reject_control_chars(v, "question", 500).strip()
        if len(cleaned) < 2:
            raise ValueError("Question must be at least 2 characters")
        return cleaned


class SaveViewRequest(BaseModel):
    repo_slug: str = Field(..., min_length=1, max_length=180)
    view_name: str = Field(..., min_length=1, max_length=64)
    positions: dict[str, dict[str, float]] = Field(default_factory=dict)
    notes: dict[str, str] = Field(default_factory=dict)

    @field_validator("view_name")
    @classmethod
    def _val_vname(cls, v: str) -> str:
        return validate_view_name(v)

    @field_validator("positions")
    @classmethod
    def _val_pos(cls, v: dict[str, dict[str, float]]) -> dict[str, dict[str, float]]:
        if len(v) > 64:
            raise ValueError("Too many positioned nodes")
        cleaned: dict[str, dict[str, float]] = {}
        for nid, coords in v.items():
            if not STRICT_NODE_ID_RE.match(str(nid)) or not isinstance(coords, dict):
                raise ValueError(f"Invalid node coordinate entry: {nid!r}")
            cleaned[nid] = {
                "dx": validate_finite_coord(coords.get("dx", 0.0), -3000.0, 3000.0),
                "dy": validate_finite_coord(coords.get("dy", 0.0), -3000.0, 3000.0),
            }
        return cleaned

    @field_validator("notes")
    @classmethod
    def _val_notes(cls, v: dict[str, str]) -> dict[str, str]:
        if len(v) > 64:
            raise ValueError("Too many notes")
        cleaned: dict[str, str] = {}
        for nid, txt in v.items():
            if not STRICT_NODE_ID_RE.match(str(nid)):
                raise ValueError(f"Invalid node ID for note: {nid!r}")
            note_clean = validate_plain_note(txt, max_len=600)
            if note_clean:
                cleaned[nid] = note_clean
        return cleaned


class ExportFormatRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=320)
    source_mode: str = Field(default="auto", pattern="^(auto|local|github|git|archive)$")
    branch: str = Field(default="", max_length=120)
    subpath: str = Field(default="", max_length=240)
    format: str = Field(..., pattern="^(standalone_html|drawio|excalidraw|onboarding_zip|attestation)$")
    svg_markup: str = Field(default="", max_length=500_000)

    @field_validator("target")
    @classmethod
    def _no_ctrl_target(cls, v: str) -> str:
        return reject_control_chars(v, "target", max_len=320)

    @field_validator("branch")
    @classmethod
    def _val_branch(cls, v: str) -> str:
        return validate_git_ref(v, allow_empty=True)

    @field_validator("subpath")
    @classmethod
    def _val_subpath(cls, v: str) -> str:
        return validate_subpath(v)


class MermaidAiEditRequest(BaseModel):
    mermaid: str = Field(..., min_length=5, max_length=24000)
    instruction: str = Field(..., min_length=2, max_length=600)
    repo_name: str = Field(default="", max_length=160)

    @field_validator("mermaid")
    @classmethod
    def _val_mmd(cls, v: str) -> str:
        return sanitize_mermaid_block(v)

    @field_validator("instruction")
    @classmethod
    def _val_inst(cls, v: str) -> str:
        s = reject_control_chars(v, "instruction", 600).strip()
        if len(s) < 2:
            raise ValueError("Instruction cannot be empty")
        return s


class GithubPrivacyRequest(BaseModel):
    use_local_gh_cli: bool = True
    github_pat: str | None = Field(default=None, max_length=300)
    git_host: str | None = Field(default=None, max_length=128)
    host_token: str | None = Field(default=None, max_length=300)
    clear_pat: bool = False


def create_app(
    projects_root: Path = PROJECTS_ROOT,
    data_dir: Path = DATA_DIR,
) -> FastAPI:
    data_dir.mkdir(parents=True, exist_ok=True)
    vault = PqcVault(data_dir)
    ingestor = RepoIngestor([projects_root], data_dir)
    analyzer = RepoArchitectureAnalyzer()
    architect = LocalLlmArchitect()
    cache_store = DiagramCacheStore(data_dir / "diagramin.sqlite3", vault)
    rate_limiter = SlidingRateLimiter(rate_per_min=240, burst=80)

    app = FastAPI(
        title="DIAGRAMIN v2.0.1 — Private Local 3D Repository Architecture Studio",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.vault = vault
    app.state.ingestor = ingestor
    app.state.analyzer = analyzer
    app.state.architect = architect
    app.state.cache_store = cache_store

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.middleware("http")
    async def hardened_security_middleware(request: Request, call_next):
        path = request.url.path
        client_ip = (request.client.host if request.client else "127.0.0.1") or "127.0.0.1"

        if path.startswith("/api/"):
            if not rate_limiter.allow(client_ip):
                return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})

            if request.method in {"POST", "PUT", "DELETE", "PATCH"}:
                if not verify_same_origin_request(request.headers):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Cross-origin mutating request blocked (CSRF protection)"},
                    )
                cl_header = request.headers.get("content-length")
                if cl_header:
                    try:
                        cl_val = int(cl_header)
                    except ValueError:
                        return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
                    max_allowed = (
                        MAX_ARCHIVE_COMPRESSED_BYTES + 65536
                        if path == "/api/upload-archive"
                        else (768 * 1024 if path == "/api/export/format" else MAX_JSON_BODY_BYTES)
                    )
                    if cl_val > max_allowed:
                        return JSONResponse(status_code=413, content={"detail": "Request payload too large"})

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), usb=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def _effective_tokens() -> tuple[str, dict[str, str], str, str]:
        sec = vault.load_secrets()
        use_cli = bool(sec.get("use_local_gh_cli", True))
        saved_pat = str(sec.get("github_pat", "") or "").strip()
        host_tokens = sec.get("host_tokens") if isinstance(sec.get("host_tokens"), dict) else {}
        gh_user, cli_token = ingestor.get_local_gh_auth(allow_cli=use_cli)
        if saved_pat:
            return (saved_pat, host_tokens, "pqc_vault_pat", gh_user)
        if use_cli and cli_token:
            return (cli_token, host_tokens, f"local_gh_cli ({gh_user or 'authenticated'})", gh_user)
        return ("", host_tokens, "anonymous_public_only", gh_user)

    async def _resolve_from_req(
        target: str,
        source_mode: str,
        branch: str = "",
        subpath: str = "",
        force_refresh: bool = False,
    ):
        gh_tok, host_toks, auth_mode, _ = _effective_tokens()
        try:
            resolved = await asyncio.to_thread(
                ingestor.resolve_target,
                target,
                source_mode,
                branch,
                gh_tok,
                force_refresh,
                subpath,
                host_toks,
            )
            return (resolved, auth_mode)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    async def _execute_analysis(req: AnalyzeRequest) -> dict[str, Any]:
        direction = "LR" if req.direction.upper() == "LR" else "TD"
        resolved, auth_mode = await _resolve_from_req(
            req.target, req.source_mode, req.branch, req.subpath, req.force_refresh
        )

        use_llm = bool(req.use_llm or req.custom_prompt.strip())
        cache_key = cache_store.make_key(
            slug=resolved.slug,
            direction=direction,
            custom_prompt=req.custom_prompt,
            layer_filter=req.layer_filter,
            use_llm=use_llm,
        )
        if not req.force_refresh:
            cached = cache_store.get(cache_key, commit_hash=resolved.commit_hash)
            if cached is not None:
                return cached

        t0 = time.monotonic()
        base_result = await asyncio.to_thread(
            analyzer.analyze,
            resolved.scan_path,
            resolved.display_name,
            direction,
            req.layer_filter,
        )

        if use_llm:
            final_result = await architect.enrich_or_modify(
                base_analysis=base_result,
                display_name=resolved.display_name,
                direction=direction,
                custom_prompt=req.custom_prompt,
            )
        else:
            final_result = {
                **base_result,
                "llm_meta": {
                    "used": False,
                    "mode": "deterministic_ast",
                    "latency_ms": int((time.monotonic() - t0) * 1000),
                },
            }

        payload = {
            "cache_key": cache_key,
            "cached": False,
            "generated_at": int(time.time()),
            "generation_ms": int((time.monotonic() - t0) * 1000),
            "custom_prompt": req.custom_prompt.strip(),
            "repo": {
                "source": resolved.source,
                "display_name": resolved.display_name,
                "slug": resolved.slug,
                "owner": resolved.owner,
                "repo": resolved.repo,
                "branch": resolved.branch,
                "subpath": resolved.subpath,
                "github_url": resolved.github_url,
                "commit_hash": resolved.commit_hash,
                "git_host": resolved.git_host,
                "auth_mode": "local_disk" if resolved.source in {"local", "archive"} else auth_mode,
            },
            **final_result,
        }
        cache_store.put(cache_key, payload)
        return payload

    def _format_markdown_export(analysis: dict[str, Any]) -> str:
        repo = analysis["repo"]
        stats = analysis["stats"]
        sbom = analysis.get("sbom", {})
        langs = ", ".join(
            f"{l['language']} ({l['lines']:,} LOC, {l['share_pct']}%)"
            for l in stats.get("languages", [])
        )
        md_lines = [
            f"# {repo['display_name']} — Architecture Diagram",
            "",
            f"- **Generated Privately By**: DIAGRAMIN v{__version__} (100% Local On-Premise Host)",
            f"- **Source**: `{repo['source']}` (`{repo['branch']}`"
            + (f" @ `{repo['commit_hash']}`" if repo.get("commit_hash") else "")
            + ")",
            f"- **License**: `{sbom.get('repository_license', 'Unspecified')}` · **Dependencies**: `{sbom.get('total_dependencies', 0)}`",
            f"- **Codebase Scale**: {stats['total_files']:,} files · {stats['total_lines']:,} LOC · {stats['diagram_nodes']} diagram components · {stats['diagram_edges']} flows",
            f"- **Languages**: {langs or 'Configuration / Mixed'}",
            "",
            "## Executive Architecture Summary",
            "",
            analysis.get("summary", ""),
            "",
            "## Architecture Flowchart (Mermaid)",
            "",
            "```mermaid",
            analysis["mermaid"],
            "```",
            "",
            "## Execution Sequence Diagram",
            "",
            "```mermaid",
            analysis.get("extra_diagrams", {}).get("sequence_mermaid", ""),
            "```",
            "",
            "## Verified Component & Path Ledger",
            "",
            "| Node ID | Layer | Component | Repository Path | LOC / Files |",
            "| :--- | :--- | :--- | :--- | ---: |",
        ]
        for nid, info in analysis["node_map"].items():
            metric = f"{info['lines']:,} LOC" if info["kind"] == "file" else f"{info['file_count']} files"
            md_lines.append(
                f"| `{nid}` | {info['layer_title']} | **{info['title']}** | `{info['path']}` | {metric} |"
            )
        md_lines.append("")
        return "\n".join(md_lines)

    @app.get("/api/health")
    async def api_health() -> dict[str, Any]:
        _, _, auth_mode, gh_user = _effective_tokens()
        llm_state = await architect.probe_health()
        return {
            "status": "ok",
            "version": __version__,
            "privacy_mode": "100% Local On-Premise (Zero 3rd-Party Cloud)",
            "crypto": vault.crypto_profile,
            "tree_sitter_languages": len(TS_LANGUAGES),
            "github_auth_mode": auth_mode,
            "gh_cli_user": gh_user,
            "local_llm": llm_state,
            "projects_root_count": len(ingestor.list_local_projects()),
        }

    @app.get("/api/projects/local")
    async def api_local_projects() -> dict[str, Any]:
        projects = await asyncio.to_thread(ingestor.list_local_projects)
        return {"projects": projects, "count": len(projects)}

    @app.get("/api/projects/github")
    async def api_github_projects() -> dict[str, Any]:
        if os.environ.get("DIAGRAMIN_DISABLE_GH_DISCOVERY") == "1":
            return {"repos": [], "count": 0}
        sec = vault.load_secrets()
        use_cli = bool(sec.get("use_local_gh_cli", True))
        saved_pat = str(sec.get("github_pat", "") or "").strip()
        repos = await asyncio.to_thread(ingestor.list_github_repos, saved_pat, use_cli, 36)
        return {"repos": repos, "count": len(repos)}

    @app.post("/api/upload-archive")
    async def api_upload_archive(file: UploadFile = File(...)) -> dict[str, Any]:
        raw = await file.read(MAX_ARCHIVE_COMPRESSED_BYTES + 1)
        if len(raw) > MAX_ARCHIVE_COMPRESSED_BYTES:
            raise HTTPException(status_code=413, detail="Archive exceeds 16 MiB limit")
        try:
            resolved = await asyncio.to_thread(
                ingestor.ingest_uploaded_archive, file.filename or "upload.zip", raw
            )
            return {
                "target": resolved.display_name,
                "source_mode": "archive",
                "slug": resolved.slug,
                "commit_hash": resolved.commit_hash,
            }
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/analyze")
    async def api_analyze(req: AnalyzeRequest) -> dict[str, Any]:
        return await _execute_analysis(req)

    @app.post("/api/drilldown")
    async def api_drilldown(req: DrilldownRequest) -> dict[str, Any]:
        resolved, _ = await _resolve_from_req(
            req.target, req.source_mode, req.branch, req.subpath, False
        )
        try:
            if req.kind == "dir":
                return await asyncio.to_thread(inspect_directory_scene, resolved.scan_path, req.path)
            return await asyncio.to_thread(inspect_file_symbols, resolved.scan_path, req.path)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/api/git/refs")
    async def api_git_refs(req: GitRefsRequest) -> dict[str, Any]:
        resolved, _ = await _resolve_from_req(req.target, req.source_mode, req.branch, req.subpath, False)
        return await asyncio.to_thread(ingestor.list_git_refs, resolved)

    @app.post("/api/git/diff")
    async def api_git_diff(req: GitDiffRequest) -> dict[str, Any]:
        resolved, _ = await _resolve_from_req(req.target, req.source_mode, "", req.subpath, False)
        try:
            file_changes = await asyncio.to_thread(
                ingestor.diff_git_refs, resolved, req.base_ref, req.head_ref
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        # Map file-level diff statuses onto current diagram nodes
        analysis = await _execute_analysis(
            AnalyzeRequest(
                target=req.target,
                source_mode=req.source_mode,
                subpath=req.subpath,
                use_llm=False,
            )
        )
        node_diff: dict[str, str] = {}
        for nid, info in analysis["node_map"].items():
            npath = info["path"]
            if info["kind"] == "dir":
                matched_statuses = [
                    st for fp, st in file_changes.items() if fp == npath or fp.startswith(f"{npath}/")
                ]
            else:
                matched_statuses = [file_changes[npath]] if npath in file_changes else []
            if matched_statuses:
                if all(s == "added" for s in matched_statuses):
                    node_diff[nid] = "added"
                elif all(s == "removed" for s in matched_statuses):
                    node_diff[nid] = "removed"
                else:
                    node_diff[nid] = "modified"

        return {
            "base_ref": req.base_ref,
            "head_ref": req.head_ref,
            "changed_files_count": len(file_changes),
            "file_changes": dict(list(file_changes.items())[:200]),
            "node_diff": node_diff,
        }

    @app.post("/api/qa")
    async def api_repo_qa(req: RepoQaRequest) -> dict[str, Any]:
        resolved, _ = await _resolve_from_req(req.target, req.source_mode, req.branch, req.subpath, False)
        analysis = await _execute_analysis(
            AnalyzeRequest(
                target=req.target,
                source_mode=req.source_mode,
                branch=req.branch,
                subpath=req.subpath,
                use_llm=False,
            )
        )
        snippets: list[dict[str, str]] = []
        for _nid, info in list(analysis["node_map"].items())[:8]:
            if info["kind"] == "file":
                try:
                    fdata = await asyncio.to_thread(ingestor.read_safe_file, resolved, info["path"], 3500)
                    if not fdata.get("redacted") and fdata.get("content"):
                        snippets.append({"path": info["path"], "excerpt": fdata["content"][:1800]})
                except Exception:
                    continue
        return await architect.answer_repo_question(
            question=req.question,
            repo_name=resolved.display_name,
            node_map=analysis["node_map"],
            snippets=snippets,
        )

    @app.get("/api/views")
    async def api_list_views(repo_slug: str = Query(..., min_length=1, max_length=180)) -> dict[str, Any]:
        views = await asyncio.to_thread(cache_store.list_views, repo_slug)
        return {"views": views, "count": len(views)}

    @app.post("/api/views")
    async def api_save_view(req: SaveViewRequest) -> dict[str, Any]:
        try:
            saved = await asyncio.to_thread(
                cache_store.save_view, req.repo_slug, req.view_name, req.positions, req.notes
            )
            return saved
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/views")
    async def api_delete_view(view_id: str = Query(..., min_length=1, max_length=260)) -> dict[str, Any]:
        removed = await asyncio.to_thread(cache_store.delete_view, view_id)
        return {"deleted": removed}

    @app.post("/api/export/format")
    async def api_export_format(req: ExportFormatRequest) -> Response:
        analysis = await _execute_analysis(
            AnalyzeRequest(
                target=req.target,
                source_mode=req.source_mode,
                branch=req.branch,
                subpath=req.subpath,
                use_llm=False,
            )
        )
        slug_safe = re.sub(r"[^a-zA-Z0-9_.-]+", "-", analysis["repo"]["repo"]).lower() or "diagram"
        scene = analysis["scene"]

        if req.format == "drawio":
            xml = export_drawio_xml(scene, analysis["repo"]["display_name"])
            return Response(
                content=xml,
                media_type="application/xml; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{slug_safe}.drawio"'},
            )

        if req.format == "excalidraw":
            exc_json = export_excalidraw_json(scene)
            return Response(
                content=exc_json,
                media_type="application/json; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{slug_safe}.excalidraw"'},
            )

        if req.format == "standalone_html":
            svg_str = req.svg_markup.strip() or render_3d_svg_python(scene)
            html_doc = export_standalone_html(analysis, svg_str)
            return Response(
                content=html_doc,
                media_type="text/html; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{slug_safe}-interactive.html"'},
            )

        if req.format == "attestation":
            att_payload = {
                "repo": analysis["repo"],
                "generated_at": int(time.time()),
                "stats": analysis["stats"],
                "sbom": analysis.get("sbom", {}),
                "security_surface": {
                    k: v
                    for k, v in analysis.get("security_surface", {}).items()
                    if k != "by_node"
                },
                "components": [
                    {"id": nid, "title": info["title"], "path": info["path"], "lines": info["lines"]}
                    for nid, info in analysis["node_map"].items()
                ],
            }
            signed = vault.sign_attestation_bundle(att_payload)
            return Response(
                content=json.dumps(signed, indent=2, sort_keys=True),
                media_type="application/json; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{slug_safe}-pqc-attestation.json"'},
            )

        # `onboarding_zip`: Full multi-file architecture onboarding documentation bundle
        buf = io.BytesIO()
        svg_3d = sanitize_svg_markup(req.svg_markup.strip()) if req.svg_markup.strip() else render_3d_svg_python(scene)
        sbom = analysis.get("sbom", {})
        sec_surf = analysis.get("security_surface", {})
        health = analysis.get("code_health", {})

        sec_md = [
            f"# {analysis['repo']['display_name']} — Security Surface, Code Health & SBOM",
            "",
            f"- **Detected License**: `{sbom.get('repository_license', 'Unspecified')}` (`{sbom.get('license_posture', 'unknown')}`)",
            f"- **Circular Import Cycles (Tarjan SCC)**: `{health.get('cycle_count', 0)}`",
            f"- **Coupling Hotspots**: `{health.get('hotspot_count', 0)}`",
            f"- **Static Trust-Boundary Entry Nodes**: `{sec_surf.get('entry_nodes', 0)}`",
            f"- **Sensitive Execution / DB Sink Nodes**: `{sec_surf.get('sink_nodes', 0)}`",
            f"- **Crypto / Auth Guard Nodes**: `{sec_surf.get('crypto_nodes', 0)}`",
            "",
            "## Third-Party Dependency Ledger (SBOM)",
            "",
            "| Ecosystem | Package | Version Constraint | Manifest |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for pkg in sbom.get("packages", []):
            sec_md.append(f"| {pkg['ecosystem']} | `{pkg['name']}` | `{pkg['version']}` | `{pkg['manifest']}` |")

        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("ARCHITECTURE.md", _format_markdown_export(analysis))
            zf.writestr("SECURITY_AND_SBOM.md", "\n".join(sec_md) + "\n")
            zf.writestr("diagram-3d.svg", svg_3d)
            zf.writestr("architecture.mmd", analysis["mermaid"])
            zf.writestr("sequence.mmd", analysis.get("extra_diagrams", {}).get("sequence_mermaid", ""))
            zf.writestr("entity-relationship.mmd", analysis.get("extra_diagrams", {}).get("er_mermaid", ""))
            zf.writestr("deployment.mmd", analysis.get("extra_diagrams", {}).get("deploy_mermaid", ""))

        return Response(
            content=buf.getvalue(),
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{slug_safe}-onboarding-docs.zip"'},
        )

    @app.post("/api/attestation/verify")
    async def api_verify_attestation(request: Request) -> dict[str, Any]:
        try:
            bundle = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON bundle") from exc
        valid = vault.verify_attestation_bundle(bundle)
        return {"valid": valid, "sig_alg": bundle.get("sig_alg", "") if isinstance(bundle, dict) else ""}

    @app.post("/api/mermaid/ai-edit")
    async def api_mermaid_ai_edit(req: MermaidAiEditRequest) -> dict[str, Any]:
        try:
            return await architect.rewrite_mermaid(
                current_mermaid=req.mermaid,
                instruction=req.instruction,
                repo_name=req.repo_name,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post("/api/file")
    async def api_inspect_file(req: FileInspectRequest) -> dict[str, Any]:
        resolved, _ = await _resolve_from_req(req.target, req.source_mode, req.branch, req.subpath, False)
        try:
            file_data = await asyncio.to_thread(ingestor.read_safe_file, resolved, req.path)
            sub_prefix = f"{resolved.subpath}/" if resolved.subpath else ""
            full_rel = f"{sub_prefix}{file_data['path']}".strip("/")
            return {
                "repo": resolved.display_name,
                "source": resolved.source,
                "branch": resolved.branch,
                "github_url": (
                    f"{resolved.github_url}/blob/{resolved.branch}/{full_rel}"
                    if resolved.github_url and file_data.get("kind") == "file"
                    else (
                        f"{resolved.github_url}/tree/{resolved.branch}/{full_rel}"
                        if resolved.github_url and file_data.get("kind") == "dir"
                        else ""
                    )
                ),
                **file_data,
            }
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/settings/github")
    async def api_get_github_settings() -> dict[str, Any]:
        sec = vault.load_secrets()
        pat = str(sec.get("github_pat", "") or "").strip()
        host_tokens = sec.get("host_tokens") if isinstance(sec.get("host_tokens"), dict) else {}
        use_cli = bool(sec.get("use_local_gh_cli", True))
        gh_user, cli_tok = ingestor.get_local_gh_auth(allow_cli=True)
        masked = f"{pat[:4]}••••••••{pat[-4:]}" if len(pat) >= 12 else ("••••" if pat else "")
        return {
            "use_local_gh_cli": use_cli,
            "gh_cli_authenticated": bool(cli_tok),
            "gh_cli_user": gh_user,
            "has_saved_pat": bool(pat),
            "masked_pat": masked,
            "configured_git_hosts": sorted(host_tokens.keys()),
            "crypto": vault.crypto_profile,
        }

    @app.post("/api/settings/github")
    async def api_save_github_settings(req: GithubPrivacyRequest) -> dict[str, Any]:
        cur = vault.load_secrets()
        cur["use_local_gh_cli"] = bool(req.use_local_gh_cli)
        if not isinstance(cur.get("host_tokens"), dict):
            cur["host_tokens"] = {}
        if req.clear_pat:
            cur["github_pat"] = ""
            cur["host_tokens"] = {}
        elif req.github_pat is not None and req.github_pat.strip():
            cand = reject_control_chars(req.github_pat.strip(), "github_pat", 300)
            if any(c.isspace() for c in cand) or len(cand) < 12:
                raise HTTPException(
                    status_code=400,
                    detail="GitHub PAT must be at least 12 non-whitespace characters",
                )
            cur["github_pat"] = cand

        if req.git_host and req.host_token:
            h_clean = req.git_host.strip().lower()
            if not STRICT_HOST_RE.match(h_clean):
                raise HTTPException(status_code=400, detail="Invalid custom Git hostname")
            t_clean = reject_control_chars(req.host_token.strip(), "host_token", 300)
            if any(c.isspace() for c in t_clean) or len(t_clean) < 8:
                raise HTTPException(status_code=400, detail="Host token must be >= 8 non-whitespace chars")
            cur["host_tokens"][h_clean] = t_clean

        await asyncio.to_thread(vault.save_secrets, cur)
        return await api_get_github_settings()

    @app.get("/local/{project}.md")
    async def export_local_markdown(project: str) -> PlainTextResponse:
        result = await _execute_analysis(
            AnalyzeRequest(target=f"local/{project}", source_mode="local", use_llm=False)
        )
        return PlainTextResponse(_format_markdown_export(result), media_type="text/markdown; charset=utf-8")

    @app.get("/{owner}/{repo}.md")
    async def export_repo_markdown(owner: str, repo: str) -> PlainTextResponse:
        if owner in {"api", "static"}:
            raise HTTPException(status_code=404, detail="Not found")
        result = await _execute_analysis(
            AnalyzeRequest(target=f"{owner}/{repo}", source_mode="auto", use_llm=False)
        )
        return PlainTextResponse(_format_markdown_export(result), media_type="text/markdown; charset=utf-8")

    @app.get("/favicon.ico")
    async def serve_favicon() -> Response:
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36">'
            '<rect x="1" y="2" width="34" height="33" rx="9" fill="#FAF5E8"/>'
            '<rect x="3" y="5" width="30" height="28" rx="7" fill="#23143B"/>'
            '<rect x="3" y="3" width="30" height="28" rx="7" fill="#D5C4FC" stroke="#23143B" stroke-width="2.2"/>'
            '<text x="18" y="22" text-anchor="middle" fill="#1F1334" font-family="monospace" font-weight="900" font-size="13.5">&lt;/&gt;</text>'
            "</svg>"
        )
        return Response(content=svg, media_type="image/svg+xml")

    @app.get("/")
    async def serve_spa_root():
        return FileResponse(str(STATIC_DIR / "index.html"))

    @app.get("/local/{project}")
    async def serve_spa_local(project: str):
        return FileResponse(str(STATIC_DIR / "index.html"))

    @app.get("/{owner}/{repo}")
    async def serve_spa_owner_repo(owner: str, repo: str):
        if owner in {"api", "static"}:
            raise HTTPException(status_code=404, detail="Not found")
        return FileResponse(str(STATIC_DIR / "index.html"))

    return app


app = create_app()
