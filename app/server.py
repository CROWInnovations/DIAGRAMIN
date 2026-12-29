# Copyright 2026 CROW Innovations
# SPDX-License-Identifier: Apache-2.0
"""DIAGRAMIN FastAPI Backend (`127.0.0.1:8088` local loopback by default).

100% Local Private GitDiagram Alternative:
- Local workspace scanning (`~/Projects/*` or `DIAGRAMIN_PROJECTS_ROOT`) + private/public
  GitHub repo ingestion (`owner/repo` or URL) using PQC-encrypted PAT or local `gh` CLI.
- Instant deterministic multi-language AST/dependency Mermaid compiler + local
  OpenAI-compatible LLM (`127.0.0.1`) 3D scene & custom prompt architect.
- Clickable node -> read-only OPSEC-shielded file & directory code inspector.
- GitDiagram URL routing (`/<owner>/<repo>`, `/local/<project>`, `/<owner>/<repo>.md`).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .analyzer import RepoArchitectureAnalyzer
from .crypto_vault import PqcVault
from .ingestor import RepoIngestor
from .llm_architect import LocalLlmArchitect

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = Path(
    os.environ.get("DIAGRAMIN_DATA_DIR", str(BASE_DIR / "data"))
).resolve()
PROJECTS_ROOT = Path(
    os.environ.get("DIAGRAMIN_PROJECTS_ROOT", str(Path.home() / "Projects"))
).resolve()

DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "diagramin.sqlite3"
THEME_SETTINGS_PATH = DATA_DIR / "user_theme_settings.json"

HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
VALID_THEME_IDS = {
    "soc_nordic_slate",
    "soc_midnight_cyan",
    "soc_stealth_emerald",
    "console_domain_coded",
    "console_cobalt_command",
    "console_daylight_soc",
    "tactical_command_bold",
    "classic_fortress",
}

DEFAULT_THEME_SETTINGS: dict[str, Any] = {
    "schemaVersion": 1,
    "themeId": "soc_midnight_cyan",
    "calmInactiveTabs": True,
    "neutralSlateTables": True,
    "selectionIntensity": "balanced",
    "workspaceFontPx": 13,
    "tabFontPx": 14,
    "sidebarDock": "left",
    "dashboardBrightness": 100,
    "bannerBrightness": 100,
    "channelEmerald": 100,
    "channelCrimson": 100,
    "channelAmber": 100,
    "channelCyan": 100,
    "channelNeutralText": 100,
    "syncMenusWithPages": True,
    "syncTabBanners": True,
    "surfaces": {
        "tabBanners": {"color": "#0B111B", "shade": 100, "opacity": 100, "brightness": 100},
        "mainPages": {"color": "#0B1220", "shade": 100, "opacity": 100, "brightness": 100},
        "level2Pages": {"color": "#0E1729", "shade": 100, "opacity": 100, "brightness": 100},
        "level3Pages": {"color": "#121D2C", "shade": 100, "opacity": 100, "brightness": 100},
        "contextMenus": {"color": "#0E1622", "shade": 100, "opacity": 98, "brightness": 100},
    },
}


def _clamp_int(val: Any, lo: int, hi: int, default: int) -> int:
    hi_safe = max(lo, hi)
    try:
        n = int(round(float(val)))
    except Exception:
        return default
    return max(lo, min(hi_safe, n))


def sanitize_theme_settings(raw: dict[str, Any]) -> dict[str, Any]:
    out = json.loads(json.dumps(DEFAULT_THEME_SETTINGS))
    if not isinstance(raw, dict):
        return out
    tid = str(raw.get("themeId", out["themeId"]))
    if tid in VALID_THEME_IDS:
        out["themeId"] = tid
    out["calmInactiveTabs"] = bool(raw.get("calmInactiveTabs", out["calmInactiveTabs"]))
    out["neutralSlateTables"] = bool(raw.get("neutralSlateTables", out["neutralSlateTables"]))
    sel = str(raw.get("selectionIntensity", "balanced")).lower()
    out["selectionIntensity"] = sel if sel in {"calm", "balanced", "bold"} else "balanced"
    out["workspaceFontPx"] = _clamp_int(raw.get("workspaceFontPx"), 10, 18, 13)
    out["tabFontPx"] = _clamp_int(raw.get("tabFontPx"), 10, 20, 14)
    dock = str(raw.get("sidebarDock", "left")).lower()
    out["sidebarDock"] = dock if dock in {"left", "right"} else "left"

    for ch_key in (
        "dashboardBrightness",
        "bannerBrightness",
        "channelEmerald",
        "channelCrimson",
        "channelAmber",
        "channelCyan",
        "channelNeutralText",
    ):
        out[ch_key] = _clamp_int(raw.get(ch_key), 45, 135, 100)

    out["syncMenusWithPages"] = bool(raw.get("syncMenusWithPages", True))
    out["syncTabBanners"] = bool(raw.get("syncTabBanners", True))

    raw_surfaces = raw.get("surfaces")
    if isinstance(raw_surfaces, dict):
        for s_key, s_def in out["surfaces"].items():
            cand = raw_surfaces.get(s_key)
            if isinstance(cand, dict):
                col = str(cand.get("color", s_def["color"])).strip()
                if HEX_COLOR_RE.match(col):
                    s_def["color"] = col.upper()
                s_def["shade"] = _clamp_int(cand.get("shade"), 45, 140, s_def["shade"])
                s_def["opacity"] = _clamp_int(cand.get("opacity"), 50, 100, s_def["opacity"])
                s_def["brightness"] = _clamp_int(
                    cand.get("brightness"), 45, 135, s_def["brightness"]
                )
    return out


def _atomic_write_json(target: Path, payload: dict[str, Any], mode: int = 0o600) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp_path), str(target))
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


class DiagramCacheStore:
    """SQLite WAL cache for generated repository architecture diagrams."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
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
                    updated_at INTEGER NOT NULL
                )
                """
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
                "SELECT commit_hash, payload_json, updated_at FROM diagrams WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            if commit_hash and row["commit_hash"] and row["commit_hash"] != commit_hash:
                return None
            data = json.loads(row["payload_json"])
            data["cached"] = True
            data["cached_at"] = int(row["updated_at"])
            return data

    def put(self, cache_key: str, payload: dict[str, Any]) -> None:
        repo = payload["repo"]
        stats = payload["stats"]
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO diagrams (
                    cache_key, slug, display_name, source, direction, custom_prompt,
                    commit_hash, total_files, total_lines, diagram_nodes, summary,
                    payload_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    commit_hash = excluded.commit_hash,
                    total_files = excluded.total_files,
                    total_lines = excluded.total_lines,
                    diagram_nodes = excluded.diagram_nodes,
                    summary = excluded.summary,
                    payload_json = excluded.payload_json,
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
                    json.dumps(payload, ensure_ascii=False),
                    now,
                ),
            )
            conn.commit()

    def list_saved(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT cache_key, slug, display_name, source, direction, custom_prompt,
                       commit_hash, total_files, total_lines, diagram_nodes, summary, updated_at
                FROM diagrams
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def delete(self, cache_key: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM diagrams WHERE cache_key = ?", (cache_key,))
            conn.commit()
            return cur.rowcount > 0


class AnalyzeRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=260)
    source_mode: str = Field(default="auto", pattern="^(auto|local|github)$")
    branch: str = Field(default="", max_length=120)
    direction: str = Field(default="TD", pattern="^(TD|LR|td|lr)$")
    use_llm: bool = Field(default=True)
    custom_prompt: str = Field(default="", max_length=500)
    layer_filter: list[str] | None = Field(default=None)
    force_refresh: bool = Field(default=False)


class MermaidAiEditRequest(BaseModel):
    mermaid: str = Field(..., min_length=5, max_length=24000)
    instruction: str = Field(..., min_length=2, max_length=600)
    repo_name: str = Field(default="", max_length=160)


class FileInspectRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=260)
    source_mode: str = Field(default="auto", pattern="^(auto|local|github)$")
    branch: str = Field(default="", max_length=120)
    path: str = Field(default="", max_length=400)


class GithubPrivacyRequest(BaseModel):
    use_local_gh_cli: bool = True
    github_pat: str | None = Field(default=None, max_length=300)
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
    cache_store = DiagramCacheStore(data_dir / "diagramin.sqlite3")
    theme_file = data_dir / "user_theme_settings.json"

    app = FastAPI(
        title="DIAGRAMIN — Private Local Repository Architecture Studio",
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
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'self'"
        )
        return response

    def _effective_github_token() -> tuple[str, str, str]:
        """Return (token, auth_mode_label, gh_cli_username)."""
        sec = vault.load_secrets()
        use_cli = bool(sec.get("use_local_gh_cli", True))
        saved_pat = str(sec.get("github_pat", "") or "").strip()
        gh_user, cli_token = ingestor.get_local_gh_auth(allow_cli=use_cli)
        if saved_pat:
            return (saved_pat, "pqc_vault_pat", gh_user)
        if use_cli and cli_token:
            return (cli_token, f"local_gh_cli ({gh_user or 'authenticated'})", gh_user)
        return ("", "anonymous_public_only", gh_user)

    async def _execute_analysis(req: AnalyzeRequest) -> dict[str, Any]:
        token, auth_mode, _ = _effective_github_token()
        direction = "LR" if req.direction.upper() == "LR" else "TD"
        try:
            resolved = await asyncio.to_thread(
                ingestor.resolve_target,
                req.target,
                req.source_mode,
                req.branch,
                token,
                req.force_refresh,
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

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
            resolved.root_path,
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
                "github_url": resolved.github_url,
                "commit_hash": resolved.commit_hash,
                "auth_mode": "local_disk" if resolved.source == "local" else auth_mode,
            },
            **final_result,
        }
        cache_store.put(cache_key, payload)
        return payload

    def _format_markdown_export(analysis: dict[str, Any]) -> str:
        repo = analysis["repo"]
        stats = analysis["stats"]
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
            f"- **Codebase Scale**: {stats['total_files']:,} files · {stats['total_lines']:,} LOC · {stats['diagram_nodes']} diagram components · {stats['diagram_edges']} dependency flows",
            f"- **Languages**: {langs or 'Configuration / Mixed'}",
            "",
            "## Executive Architecture Summary",
            "",
            analysis.get("summary", ""),
            "",
            "## Interactive Architecture Flowchart (Mermaid)",
            "",
            "```mermaid",
            analysis["mermaid"],
            "```",
            "",
            "## Verified Component & Path Ledger",
            "",
            "| Node ID | Layer | Component | Repository Path | LOC / Files |",
            "| :--- | :--- | :--- | :--- | ---: |",
        ]
        for nid, info in analysis["node_map"].items():
            metric = (
                f"{info['lines']:,} LOC"
                if info["kind"] == "file"
                else f"{info['file_count']} files"
            )
            md_lines.append(
                f"| `{nid}` | {info['layer_title']} | **{info['title']}** — {info['subtitle']} | `{info['path']}` | {metric} |"
            )
        md_lines.append("")
        return "\n".join(md_lines)

    @app.get("/api/health")
    async def api_health() -> dict[str, Any]:
        _, auth_mode, gh_user = _effective_github_token()
        llm_state = await architect.probe_health()
        return {
            "status": "ok",
            "version": __version__,
            "privacy_mode": "100% Local On-Premise (Zero 3rd-Party Cloud)",
            "crypto": vault.crypto_profile,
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

    @app.get("/api/diagrams/saved")
    async def api_saved_diagrams() -> dict[str, Any]:
        items = await asyncio.to_thread(cache_store.list_saved, 60)
        return {"items": items, "count": len(items)}

    @app.delete("/api/diagrams/saved")
    async def api_delete_saved_diagram(cache_key: str = Query(..., min_length=1)) -> dict[str, Any]:
        removed = await asyncio.to_thread(cache_store.delete, cache_key)
        return {"deleted": removed}

    @app.post("/api/analyze")
    async def api_analyze(req: AnalyzeRequest) -> dict[str, Any]:
        return await _execute_analysis(req)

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
        token, _, _ = _effective_github_token()
        try:
            resolved = await asyncio.to_thread(
                ingestor.resolve_target,
                req.target,
                req.source_mode,
                req.branch,
                token,
                False,
            )
            file_data = await asyncio.to_thread(
                ingestor.read_safe_file, resolved, req.path
            )
            return {
                "repo": resolved.display_name,
                "source": resolved.source,
                "branch": resolved.branch,
                "github_url": (
                    f"{resolved.github_url}/blob/{resolved.branch}/{file_data['path']}"
                    if resolved.github_url and file_data.get("kind") == "file"
                    else (
                        f"{resolved.github_url}/tree/{resolved.branch}/{file_data['path'].strip('/')}"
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

    @app.get("/api/settings/theme")
    async def api_get_theme_settings() -> dict[str, Any]:
        if theme_file.is_file():
            try:
                loaded = json.loads(theme_file.read_text(encoding="utf-8"))
                return sanitize_theme_settings(loaded)
            except Exception:
                pass
        return sanitize_theme_settings(DEFAULT_THEME_SETTINGS)

    @app.post("/api/settings/theme")
    async def api_save_theme_settings(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
        cleaned = sanitize_theme_settings(body)
        await asyncio.to_thread(_atomic_write_json, theme_file, cleaned, 0o600)
        return cleaned

    @app.get("/api/settings/github")
    async def api_get_github_settings() -> dict[str, Any]:
        sec = vault.load_secrets()
        pat = str(sec.get("github_pat", "") or "").strip()
        use_cli = bool(sec.get("use_local_gh_cli", True))
        gh_user, cli_tok = ingestor.get_local_gh_auth(allow_cli=True)
        masked = f"{pat[:4]}••••••••{pat[-4:]}" if len(pat) >= 12 else ("••••" if pat else "")
        return {
            "use_local_gh_cli": use_cli,
            "gh_cli_authenticated": bool(cli_tok),
            "gh_cli_user": gh_user,
            "has_saved_pat": bool(pat),
            "masked_pat": masked,
            "crypto": vault.crypto_profile,
        }

    @app.post("/api/settings/github")
    async def api_save_github_settings(req: GithubPrivacyRequest) -> dict[str, Any]:
        cur = vault.load_secrets()
        cur["use_local_gh_cli"] = bool(req.use_local_gh_cli)
        if req.clear_pat:
            cur["github_pat"] = ""
        elif req.github_pat is not None and req.github_pat.strip():
            cand = req.github_pat.strip()
            if any(c.isspace() for c in cand) or len(cand) < 12:
                raise HTTPException(
                    status_code=400,
                    detail="GitHub PAT must be at least 12 non-whitespace characters",
                )
            cur["github_pat"] = cand
        await asyncio.to_thread(vault.save_secrets, cur)
        return await api_get_github_settings()

    @app.get("/local/{project}.md")
    async def export_local_markdown(project: str) -> PlainTextResponse:
        result = await _execute_analysis(
            AnalyzeRequest(target=f"local/{project}", source_mode="local")
        )
        return PlainTextResponse(_format_markdown_export(result), media_type="text/markdown; charset=utf-8")

    @app.get("/{owner}/{repo}.md")
    async def export_repo_markdown(owner: str, repo: str) -> PlainTextResponse:
        if owner in {"api", "static"}:
            raise HTTPException(status_code=404, detail="Not found")
        result = await _execute_analysis(
            AnalyzeRequest(target=f"{owner}/{repo}", source_mode="auto")
        )
        return PlainTextResponse(_format_markdown_export(result), media_type="text/markdown; charset=utf-8")

    @app.get("/favicon.ico")
    async def serve_favicon() -> Response:
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            '<rect width="32" height="32" rx="6" fill="#0B1220" stroke="#38BDF8" stroke-width="2"/>'
            '<text x="16" y="21" text-anchor="middle" fill="#38BDF8" font-family="monospace" font-weight="bold" font-size="13">&lt;/&gt;</text>'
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
