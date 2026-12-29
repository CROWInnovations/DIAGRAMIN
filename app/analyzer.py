"""Deterministic Multi-Language Repository Architecture Analyzer.

Produces:
1. A rich GitDiagram-v2 3D Spatial Architecture Graph (`scene`) containing:
   - Real inferred Top Actor spheres (`Administrator`, `CLI User`, `Web Operator`)
   - Cohesive Pastel Domain Containers (`OPERATIONS`, `ENFORCEMENT` / `CORE ENGINE`,
     `POLICY DATA` / `DATA & CONFIGS`, `MONITORING` / `INTERFACE`)
   - 10-16 high-signal Component Cards with human-readable titles + exact monospace
     repository paths (`node_map` 100% verified against real disk paths)
   - Labeled solid & dashed dependency flows with action verbs (`reloads rules`,
     `reads settings`, `writes lists`, `uses attribution`, `queries state`)
2. A synchronized valid Mermaid `flowchart TD` / `LR` export (`mermaid`) for
   `Edit in Mermaid`, `.mmd`, and `.md` exports.
"""

from __future__ import annotations

import ast
import os
import posixpath
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .deep_inspector import (
    build_extra_diagrams,
    compute_code_health,
    extract_sbom_and_license,
    scan_security_surface,
)
from .ingestor import BINARY_EXTENSIONS, IGNORED_DIRS, is_secret_path

LANG_BY_EXT = {
    ".py": "Python",
    ".sh": "Shell",
    ".bash": "Shell",
    ".zsh": "Shell",
    ".ps1": "PowerShell",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".jsx": "JavaScript",
    ".html": "HTML",
    ".css": "CSS",
    ".cs": "C#",
    ".csproj": "C#",
    ".go": "Go",
    ".rs": "Rust",
    ".c": "C/C++",
    ".h": "C/C++",
    ".cpp": "C/C++",
    ".cc": "C/C++",
    ".hpp": "C/C++",
    ".ino": "C/C++",
    ".java": "Java",
    ".kt": "Kotlin",
    ".rb": "Ruby",
    ".php": "PHP",
    ".swift": "Swift",
    ".sql": "SQL",
    ".json": "JSON",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".toml": "TOML",
    ".conf": "Config",
    ".ini": "Config",
    ".service": "Systemd",
    ".md": "Markdown",
}

LAYER_META: dict[str, dict[str, str]] = {
    "entry": {
        "id": "SG_ENTRY",
        "title": "OPERATIONS",
        "palette": "rose",
        "class": "layerEntry",
        "order": "1",
    },
    "security": {
        "id": "SG_SEC",
        "title": "ENFORCEMENT",
        "palette": "sand",
        "class": "layerSec",
        "order": "2",
    },
    "core": {
        "id": "SG_CORE",
        "title": "CORE ENGINE",
        "palette": "sand",
        "class": "layerCore",
        "order": "3",
    },
    "data": {
        "id": "SG_DATA",
        "title": "DATA & CONFIGS",
        "palette": "periwinkle",
        "class": "layerData",
        "order": "4",
    },
    "monitoring": {
        "id": "SG_MON",
        "title": "MONITORING",
        "palette": "mint",
        "class": "layerMon",
        "order": "5",
    },
    "ui": {
        "id": "SG_UI",
        "title": "INTERFACE & WEB",
        "palette": "lilac",
        "class": "layerUi",
        "order": "6",
    },
    "ops": {
        "id": "SG_OPS",
        "title": "AUTOMATION & TESTS",
        "palette": "aqua",
        "class": "layerOps",
        "order": "7",
    },
}

ACRONYM_MAP = {
    "cli": "CLI",
    "ui": "UI",
    "api": "API",
    "ip": "IP",
    "ips": "IPs",
    "pqc": "PQC",
    "llm": "LLM",
    "db": "Database",
    "sql": "SQL",
    "ipc": "IPC",
    "geo": "GeoIP",
    "geoip": "GeoIP",
    "cert": "Certificate",
    "oms": "OMS",
    "tls": "TLS",
    "pki": "PKI",
    "x11": "X11",
    "gui": "GUI",
    "opsec": "OPSEC",
}

JS_IMPORT_RE = re.compile(
    r"""(?:import\s+[\s\S]*?\s+from\s+|import\s+|require\s*\(\s*)['"]([^'"]+)['"]"""
)
HTML_ASSET_RE = re.compile(r"""(?:src|href)\s*=\s*['"]([^'"]+)['"]""", re.IGNORECASE)
SHELL_CALL_RE = re.compile(
    r"""(?:source|\.|bash|sh|python3?)\s+["']?(?:\$\{?[A-Za-z0-9_]+\}?/|\./)?([A-Za-z0-9_./-]+\.(?:sh|py|conf))"""
)
CS_PROJECT_REF_RE = re.compile(r"""ProjectReference\s+Include=["']([^"']+)["']""")
C_INCLUDE_RE = re.compile(r"""^\s*#include\s+"([^"]+)" """, re.MULTILINE | re.VERBOSE)
RUST_MOD_USE_RE = re.compile(r"""^\s*(?:pub\s+)?(?:mod|use\s+crate::|use\s+super::)([A-Za-z0-9_]+)""", re.MULTILINE)
GO_IMPORT_RE = re.compile(r"""["']([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)["']""")
JAVA_CS_IMPORT_RE = re.compile(r"""^\s*(?:import|using)\s+([A-Za-z0-9_.]+)\s*;""", re.MULTILINE)


@dataclass
class RepoFileInfo:
    rel_path: str
    ext: str
    language: str
    size_bytes: int
    lines: int
    layer: str
    human_title: str
    role_hint: str
    redacted: bool = False
    has_admin_priv: bool = False
    has_cli_args: bool = False
    has_web_routes: bool = False
    imports_raw: list[str] = field(default_factory=list)


def classify_layer(rel_path: str) -> tuple[str, str]:
    """Classify a repository relative path into cohesive GitDiagram domain layers."""
    low = rel_path.lower()
    parts = low.split("/")
    fname = parts[-1]
    top = parts[0] if len(parts) > 1 else ""

    if (
        top in {"tests", "test", "__tests__", "spec", "scripts", ".github", "systemd", "deploy", "docker"}
        or fname.startswith("test_")
        or fname.endswith(("_test.py", ".spec.ts", ".test.ts", ".test.js", ".service"))
        or "hook" in fname
    ):
        return ("ops", "Verification & Automation")

    if any(
        k in fname
        for k in ("monitor", "lookup", "forensic", "geo_cert", "telemetry", "audit", "logger", "health", "scanner")
    ):
        if "lookup" in fname:
            return ("entry", "Traffic & Attribution CLI")
        return ("monitoring", "Live Telemetry & Attribution")

    if top == "logs" or fname.endswith((".log", ".jsonl")):
        return ("monitoring", "Traffic & Audit Logs")

    if (
        top in {"web", "static", "frontend", "ui", "client", "templates", "views"}
        or fname.endswith((".html", ".css", ".tsx", ".jsx"))
        or any(k in fname for k in ("console", "tray", "gui", "cli_ui", "x11", "banner", "notify", "dashboard"))
    ):
        return ("ui", "Interactive Console & Web UI")

    if top == "assets":
        return ("data", "Visual Assets")

    if (
        fname
        in {
            "install.sh",
            "uninstall.sh",
            "main.py",
            "cli.py",
            "__main__.py",
            "manage.py",
            "run.sh",
            "start.sh",
            "build.sh",
        }
        or (top == "bin" and "." not in fname and "helper" not in fname)
        or fname.endswith("-update.py")
    ):
        return ("entry", "CLI & Operations Entrypoint")

    if any(
        k in low
        for k in (
            "firewall",
            "browser-policy",
            "browser_policy",
            "pqc",
            "crypto",
            "vault",
            "hardening",
            "privesc",
            "auth",
            "security",
            "sandbox",
            "remediate",
            "access-engine",
            "access_engine",
            "admin-helper",
        )
    ):
        return ("security", "Security & Policy Enforcement")

    if (
        top in {"etc", "config", "configs", "lists", "data", "db", "migrations", "schemas", "sql"}
        or "build-ip-lists" in fname
        or fname.endswith((".conf", ".json", ".yaml", ".yml", ".toml", ".sql", ".tsv", ".csv", ".policy"))
        or (fname.endswith(".txt") and fname != "requirements.txt")
    ):
        return ("data", "Policy Data & Configuration")

    if fname in {"readme.md", "changelog.md", "version", "pyproject.toml", "requirements.txt", "package.json", "cargo.toml", "go.mod"}:
        return ("ops", "Project Manifest")

    return ("core", "Core Service Engine")


def humanize_component_title(rel_path: str, doc_hint: str = "", repo_name: str = "") -> str:
    """Turn a file/dir path + docstring into a crisp 2-3 word GitDiagram human card title."""
    fname = Path(rel_path).name
    low = fname.lower()

    # Clean known directory cluster names across arbitrary ecosystems
    dir_titles = {
        "lists": "Data Lists",
        "etc": "Config Overrides",
        "logs": "Runtime Logs",
        "web": "Web Interface",
        "static": "Static Assets",
        "frontend": "Frontend UI",
        "client": "Client App",
        "components": "UI Components",
        "pages": "App Pages",
        "routes": "Route Handlers",
        "api": "API Endpoints",
        "controllers": "Controllers",
        "services": "Domain Services",
        "models": "Data Models",
        "db": "Database Layer",
        "migrations": "DB Migrations",
        "cmd": "CLI Commands",
        "pkg": "Shared Packages",
        "internal": "Internal Core",
        "include": "Header Interfaces",
        "firmware": "Device Firmware",
        "drivers": "Hardware Drivers",
        "tests": "Test Suite",
        "test": "Test Suite",
        "scripts": "Automation Scripts",
        "docs": "Documentation",
    }
    if rel_path in dir_titles or (low in dir_titles and "/" not in rel_path):
        return dir_titles.get(rel_path) or dir_titles[low]
    if low in {"package.json", "pyproject.toml", "cargo.toml", "go.mod", "platformio.ini", "cmakelists.txt"}:
        return "Build Manifest"
    if low.endswith(".conf") or low in {"config.yaml", "config.yml", "config.json", "settings.py"}:
        return "Configuration"
    if low == "install.sh":
        return "System Installer"

    stem = Path(fname).stem if "." in fname else fname
    # Strip leading repo prefix e.g. `myapp-monitor` -> `monitor` unless stem equals repo name
    repo_clean = re.sub(r"[^a-z0-9]", "", (repo_name or "").lower())
    tokens = [t for t in re.split(r"[-_./]+", stem) if t]
    if len(tokens) > 1 and repo_clean and tokens[0].lower() == repo_clean:
        tokens = tokens[1:]

    joined_low = "-".join(t.lower() for t in tokens)
    friendly_overrides = {
        "build-firewall-ruleset": "Firewall Rules Compiler",
        "browser-policy": "Browser Policies",
        "build-ip-lists": "IP List Builder",
        "lookup": "Attribution Lookup",
        "monitor": "Connection Monitor",
        "geo-cert": "GeoIP & Cert Engine",
        "pqc-crypto": "PQC Crypto Vault",
        "crypto-vault": "PQC Crypto Vault",
        "admin-helper": "Polkit Admin Helper",
        "access-engine": "Access Policy Engine",
        "console": "Forensic Web Console",
        "hardening": "System Hardening",
        "privesc-scanner": "PrivEsc Scanner",
        "remediate": "Auto Remediation",
        "forensics": "Process Forensics",
        "llm-architect": "Local AI Architect",
        "analyzer": "Architecture Analyzer",
        "ingestor": "Repo Ingestor",
        "server": "API & Web Server",
    }
    if joined_low in friendly_overrides:
        return friendly_overrides[joined_low]

    if len(tokens) == 1 and repo_clean and tokens[0].lower() == repo_clean:
        return f"{fname} CLI" if "." not in fname else fname

    words = []
    for tok in tokens[:4]:
        tl = tok.lower()
        if tl in ACRONYM_MAP:
            words.append(ACRONYM_MAP[tl])
        else:
            words.append(tok.capitalize())
    title = " ".join(words).strip()
    return title[:28] if title else fname[:28]


def _extract_file_details(full_path: Path, rel_path: str, ext: str) -> tuple[str, int, list[str], bool, bool, bool]:
    """Read a non-secret source file to extract docstring, LOC, references, and entrypoint traits."""
    try:
        raw = full_path.read_bytes()
    except OSError:
        return ("", 0, [], False, False, False)
    if b"\x00" in raw[:2048]:
        return ("Binary artifact", 0, [], False, False, False)
    text = raw[:160_000].decode("utf-8", errors="replace")
    line_count = text.count("\n") + (1 if text else 0)
    refs: list[str] = []
    hint = ""

    low_sample = text[:18_000].lower()
    has_admin = any(k in low_sample for k in ("pkexec", "polkit", "geteuid() == 0", "sudo ", "nft ", "iptables", "systemctl"))
    has_cli = any(k in low_sample for k in ("argparse", "sys.argv", "click.command", "typer", "getopts", "case \"$1\""))
    has_web = any(k in low_sample for k in ("fastapi", "@app.get", "@app.post", "httpserver", "flask", "domcontentloaded"))

    if ext == ".py" or ("." not in Path(rel_path).name and text.startswith("#!") and "python" in text[:80]):
        try:
            tree = ast.parse(text)
            doc = ast.get_docstring(tree) or ""
            if doc:
                first_doc = doc.strip().splitlines()[0].strip(" -—:")
                if "—" in first_doc:
                    first_doc = first_doc.split("—", 1)[1].strip()
                hint = first_doc[:80]
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        refs.append(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if node.level > 0:
                        refs.append("." * node.level + mod)
                    elif mod:
                        refs.append(mod)
                        for alias in node.names:
                            refs.append(f"{mod}.{alias.name}")
        except SyntaxError:
            pass
        for m in re.finditer(
            r"""['"]([A-Za-z0-9_./-]+(?:\.py|\.sh|\.conf|\.json|\.html|\.policy|-helper|-engine|-monitor|-console|-lookup|lists/|etc/|logs/))['"]""",
            text,
        ):
            refs.append(m.group(1))

    elif ext in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        for m in JS_IMPORT_RE.finditer(text):
            refs.append(m.group(1))
        if "/api/" in text or "fetch(" in text:
            refs.append("__API_CALL__")

    elif ext == ".html":
        for m in HTML_ASSET_RE.finditer(text):
            refs.append(m.group(1))

    elif ext in {".sh", ".bash", ".zsh"} or ("." not in Path(rel_path).name):
        for m in SHELL_CALL_RE.finditer(text):
            refs.append(m.group(1))
        for m in re.finditer(r"\b([A-Za-z0-9_]+-[A-Za-z0-9_-]+(?:\.py|\.sh|\.conf)?)\b", text):
            refs.append(m.group(1))

    elif ext == ".csproj":
        for m in CS_PROJECT_REF_RE.finditer(text):
            refs.append(m.group(1).replace("\\", "/"))

    elif ext in {".c", ".cpp", ".cc", ".h", ".hpp", ".ino"}:
        if "int main(" in text or "void setup(" in text or "app_main(" in text:
            has_cli = True
        for m in re.finditer(r'^\s*#include\s+"([^"]+)"', text, re.MULTILINE):
            refs.append(m.group(1))

    elif ext == ".rs":
        if "fn main(" in text:
            has_cli = True
        for m in RUST_MOD_USE_RE.finditer(text):
            refs.append(f"{m.group(1)}.rs")
            refs.append(f"{m.group(1)}/mod.rs")

    elif ext == ".go":
        if "func main(" in text:
            has_cli = True
        if "http.Handle" in text or "gin." in text or "chi." in text or "echo." in text or "fiber." in text:
            has_web = True
        for m in GO_IMPORT_RE.finditer(text):
            imp = m.group(1)
            refs.append(imp.split("/")[-1])

    elif ext in {".cs", ".java", ".kt"}:
        if "static void Main(" in text or "public static void main(" in text:
            has_cli = True
        if "Controller" in rel_path or "MapGet(" in text or "@RestController" in text:
            has_web = True
        for m in JAVA_CS_IMPORT_RE.finditer(text):
            refs.append(m.group(1).split(".")[-1])

    return (hint, line_count, refs, has_admin, has_cli, has_web)


def _sanitize_mermaid_label(text: str) -> str:
    cleaned = (
        (text or "")
        .replace('"', "'")
        .replace("`", "'")
        .replace("[", "(")
        .replace("]", ")")
        .replace("{", "(")
        .replace("}", ")")
        .replace("<", "")
        .replace(">", "")
        .replace("|", "/")
        .replace("\r", " ")
        .replace("\n", " ")
    )
    return re.sub(r"\s+", " ", cleaned).strip()[:64]


class RepoArchitectureAnalyzer:
    """Builds a GitDiagram-style 3D domain scene + synchronized Mermaid flowchart."""

    MAX_SCAN_FILES = 1800
    MAX_SCENE_CARDS = 14

    def analyze(
        self,
        repo_root: Path,
        display_name: str,
        direction: str = "TD",
        layer_filter: list[str] | None = None,
    ) -> dict[str, Any]:
        root_real = Path(os.path.realpath(str(repo_root)))
        repo_short = display_name.split("/")[-1]
        direction = "LR" if str(direction).upper() == "LR" else "TD"
        active_layers = (
            {l for l in layer_filter if l in LAYER_META}
            if layer_filter
            else set(LAYER_META.keys())
        )
        if not active_layers:
            active_layers = set(LAYER_META.keys())

        files: list[RepoFileInfo] = []
        tree_entries: list[dict[str, Any]] = []
        lang_lines: Counter[str] = Counter()
        lang_files: Counter[str] = Counter()
        total_lines = 0
        total_bytes = 0
        redacted_count = 0

        for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
            rel_dir = (
                ""
                if Path(dirpath) == root_real
                else Path(dirpath).relative_to(root_real).as_posix()
            )
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in IGNORED_DIRS
                and not d.startswith(".git")
                and not (Path(dirpath) / d).is_symlink()
                and f"{rel_dir}/{d}".strip("/") not in IGNORED_DIRS
            )
            if rel_dir:
                tree_entries.append(
                    {
                        "path": rel_dir,
                        "name": Path(rel_dir).name,
                        "kind": "dir",
                        "depth": rel_dir.count("/"),
                    }
                )

            for fname in sorted(filenames):
                if len(files) >= self.MAX_SCAN_FILES:
                    break
                fpath = Path(dirpath) / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                rel_path = fpath.relative_to(root_real).as_posix()
                ext = fpath.suffix.lower()
                redacted = is_secret_path(rel_path)
                size_b = fpath.stat().st_size
                total_bytes += size_b
                layer, default_role = classify_layer(rel_path)

                if redacted:
                    redacted_count += 1
                    lang = "Protected Secret"
                    hint = "OPSEC Shielded"
                    lines = 0
                    refs: list[str] = []
                    has_admin = has_cli = has_web = False
                elif ext in BINARY_EXTENSIONS:
                    lang = "Binary/Asset"
                    hint = f"Asset ({ext})"
                    lines = 0
                    refs = []
                    has_admin = has_cli = has_web = False
                else:
                    lang = LANG_BY_EXT.get(ext, "")
                    if not lang and "." not in fname:
                        try:
                            head_b = fpath.open("rb").read(120)
                            if head_b.startswith(b"#!"):
                                lang = "Python" if b"python" in head_b else "Shell"
                        except OSError:
                            pass
                    lang = lang or "Other"
                    hint, lines, refs, has_admin, has_cli, has_web = _extract_file_details(
                        fpath, rel_path, ext
                    )
                    if lines > 0 and lang not in {"Binary/Asset", "Other"}:
                        lang_lines[lang] += lines
                        lang_files[lang] += 1
                        total_lines += lines

                files.append(
                    RepoFileInfo(
                        rel_path=rel_path,
                        ext=ext,
                        language=lang,
                        size_bytes=size_b,
                        lines=lines,
                        layer=layer,
                        human_title=humanize_component_title(rel_path, hint, repo_short),
                        role_hint=hint or default_role,
                        redacted=redacted,
                        has_admin_priv=has_admin,
                        has_cli_args=has_cli,
                        has_web_routes=has_web,
                        imports_raw=refs,
                    )
                )
                tree_entries.append(
                    {
                        "path": rel_path,
                        "name": fname,
                        "kind": "file",
                        "depth": rel_path.count("/"),
                        "layer": layer,
                        "lines": lines,
                        "size_bytes": size_b,
                        "redacted": redacted,
                    }
                )
            if len(files) >= self.MAX_SCAN_FILES:
                break

        by_rel: dict[str, RepoFileInfo] = {f.rel_path: f for f in files}
        by_basename: dict[str, list[str]] = defaultdict(list)
        by_stem: dict[str, list[str]] = defaultdict(list)
        top_dirs_present = {f.rel_path.split("/")[0] for f in files if "/" in f.rel_path}

        for f in files:
            bname = Path(f.rel_path).name
            stem = Path(f.rel_path).stem
            by_basename[bname].append(f.rel_path)
            by_stem[stem].append(f.rel_path)
            if f.ext == ".py":
                by_stem[f.rel_path[:-3].replace("/", ".")].append(f.rel_path)

        file_edges: list[tuple[str, str, str, bool]] = []
        dir_refs: list[tuple[str, str]] = []
        api_servers = [
            f.rel_path
            for f in files
            if f.has_web_routes and f.ext in {".py", ".ts", ".js", ".go", ".cs"}
        ]

        for f in files:
            if f.redacted:
                continue
            src_dir = posixpath.dirname(f.rel_path)
            for ref in f.imports_raw:
                if ref == "__API_CALL__":
                    for srv in api_servers[:2]:
                        if srv != f.rel_path:
                            file_edges.append((f.rel_path, srv, "calls API", False))
                    continue
                clean_r = ref.strip("/")
                if clean_r in top_dirs_present:
                    dir_refs.append((f.rel_path, clean_r))
                    continue
                target_path = self._resolve_reference(
                    src_dir=src_dir,
                    ref=ref,
                    by_rel=by_rel,
                    by_basename=by_basename,
                    by_stem=by_stem,
                )
                if target_path and target_path != f.rel_path:
                    lbl, dashed = self._infer_verb_and_style(f, by_rel[target_path])
                    file_edges.append((f.rel_path, target_path, lbl, dashed))

        nodes, file_to_node = self._select_curated_cards(
            files=files,
            file_edges=file_edges,
            active_layers=active_layers,
            repo_short=repo_short,
        )

        nodes_by_id = {n["id"]: n for n in nodes}
        node_by_dir = {n["path"]: n["id"] for n in nodes if n["kind"] == "dir"}

        comp_edges_map: dict[tuple[str, str], tuple[str, bool, int]] = {}
        for src_f, dst_f, lbl, dashed in file_edges:
            sn = file_to_node.get(src_f)
            dn = file_to_node.get(dst_f)
            if sn and dn and sn != dn:
                prev = comp_edges_map.get((sn, dn))
                comp_edges_map[(sn, dn)] = (
                    lbl if not prev else prev[0],
                    dashed if not prev else prev[1],
                    (prev[2] if prev else 0) + 1,
                )

        for src_f, dname in dir_refs:
            sn = file_to_node.get(src_f)
            dn = node_by_dir.get(dname)
            if sn and dn and sn != dn and (sn, dn) not in comp_edges_map:
                lbl = "writes lists" if "build" in src_f else ("searches logs" if dname == "logs" else "loads lists")
                comp_edges_map[(sn, dn)] = (lbl, dname == "logs", 2)

        self._ensure_cohesive_domain_links(nodes, comp_edges_map)

        # Keep clean, balanced edge density (max 4 outgoing per card, <= 18 total flows)
        out_count: Counter[str] = Counter()
        curated_edges: list[dict[str, Any]] = []
        for (sn, dn), (lbl, dashed, weight) in sorted(
            comp_edges_map.items(), key=lambda kv: (-kv[1][2], kv[0][0], kv[0][1])
        ):
            if out_count[sn] >= 4:
                continue
            # Avoid visual 2-way cycle clutter between the same pair
            if any(e["source"] == dn and e["target"] == sn for e in curated_edges):
                continue
            out_count[sn] += 1
            curated_edges.append(
                {
                    "source": sn,
                    "target": dn,
                    "label": lbl,
                    "dashed": dashed,
                    "weight": weight,
                }
            )
            if len(curated_edges) >= 18:
                break

        actors, actor_edges = self._infer_top_actors(files, nodes, file_to_node)
        scene = self._build_spatial_scene(
            nodes=nodes,
            edges=curated_edges,
            actors=actors,
            actor_edges=actor_edges,
            repo_short=repo_short,
        )

        mermaid_tuples = [
            (e["source"], e["target"], e["label"], e["weight"]) for e in curated_edges
        ]
        mermaid_code = self.compile_mermaid(
            direction=direction,
            nodes=nodes,
            edges=mermaid_tuples,
            actors=actors,
            actor_edges=actor_edges,
        )

        incoming_by_node: dict[str, list[dict[str, str]]] = defaultdict(list)
        outgoing_by_node: dict[str, list[dict[str, str]]] = defaultdict(list)
        for e in curated_edges:
            s, t, lbl = e["source"], e["target"], e["label"]
            outgoing_by_node[s].append(
                {"id": t, "title": nodes_by_id[t]["title"], "path": nodes_by_id[t]["path"], "label": lbl}
            )
            incoming_by_node[t].append(
                {"id": s, "title": nodes_by_id[s]["title"], "path": nodes_by_id[s]["path"], "label": lbl}
            )

        node_map: dict[str, dict[str, Any]] = {}
        for n in nodes:
            nid = n["id"]
            node_map[nid] = {
                "id": nid,
                "title": n["title"],
                "subtitle": n["display_path"],
                "role_hint": n["subtitle"],
                "path": n["path"],
                "kind": n["kind"],
                "layer": n["layer"],
                "layer_title": LAYER_META[n["layer"]]["title"],
                "lines": n["lines"],
                "file_count": n["file_count"],
                "incoming": incoming_by_node.get(nid, []),
                "outgoing": outgoing_by_node.get(nid, []),
            }

        languages = [
            {
                "language": lang,
                "lines": lines,
                "files": lang_files[lang],
                "share_pct": round((lines / max(1, total_lines)) * 100.0, 1),
            }
            for lang, lines in lang_lines.most_common(8)
        ]

        summary = self._build_deterministic_summary(
            display_name=display_name,
            total_files=len(files),
            total_lines=total_lines,
            languages=languages,
            nodes=nodes,
            redacted_count=redacted_count,
        )

        code_health = compute_code_health(
            files=files,
            file_edges=file_edges,
            file_to_node=file_to_node,
            nodes=nodes,
        )
        security_surface = scan_security_surface(
            repo_root=root_real,
            files=files,
            file_to_node=file_to_node,
            nodes=nodes,
        )
        sbom = extract_sbom_and_license(root_real)
        extra_diagrams = build_extra_diagrams(
            repo_root=root_real,
            files=files,
            scene=scene,
            node_map=node_map,
        )
        guided_tour = self._build_default_tour(scene=scene, node_map=node_map)

        return {
            "stats": {
                "total_files": len(files),
                "total_lines": total_lines,
                "total_bytes": total_bytes,
                "diagram_nodes": len(nodes),
                "diagram_edges": len(curated_edges) + len(actor_edges),
                "redacted_secret_files": redacted_count,
                "languages": languages,
            },
            "summary": summary,
            "scene": scene,
            "mermaid": mermaid_code,
            "extra_diagrams": extra_diagrams,
            "code_health": code_health,
            "security_surface": security_surface,
            "sbom": sbom,
            "guided_tour": guided_tour,
            "direction": direction,
            "node_map": node_map,
            "edges": curated_edges,
            "layers": [
                {
                    "key": k,
                    "title": meta["title"],
                    "count": sum(1 for n in nodes if n["layer"] == k),
                    "active": k in active_layers,
                }
                for k, meta in LAYER_META.items()
                if sum(1 for f in files if f.layer == k) > 0
            ],
            "tree": tree_entries[:900],
        }

    def _build_default_tour(
        self, scene: dict[str, Any], node_map: dict[str, dict[str, Any]]
    ) -> list[dict[str, str]]:
        steps: list[dict[str, str]] = []
        for grp in scene.get("groups", []):
            g_title = grp.get("title", "DOMAIN")
            for card in grp.get("cards", [])[:2]:
                cid = card["id"]
                info = node_map.get(cid, {})
                outs = ", ".join(o["title"] for o in info.get("outgoing", [])[:3])
                caption = (
                    f"Part of {g_title} ({card.get('path', '')}). "
                    + (f"Connects directly to {outs}." if outs else "Handles core domain responsibilities.")
                )
                steps.append(
                    {
                        "node_id": cid,
                        "title": f"{g_title} · {card.get('title', cid)}",
                        "path": card.get("path", ""),
                        "caption": caption,
                    }
                )
                if len(steps) >= 7:
                    return steps
        return steps

    def _infer_verb_and_style(self, src: RepoFileInfo, dst: RepoFileInfo) -> tuple[str, bool]:
        sf = Path(src.rel_path).name.lower()
        df = Path(dst.rel_path).name.lower()
        if "firewall" in df:
            return ("reloads rules", True)
        if "policy" in df or "hardening" in df:
            return ("manages policies", True)
        if "monitor" in df or "daemon" in df:
            return ("manages daemon", True)
        if df.endswith((".conf", ".toml", ".yaml", ".yml", ".ini")):
            return ("reads settings", False)
        if "geo" in df or "cert" in df:
            return ("uses attribution", False)
        if "pqc" in df or "crypto" in df or "vault" in df:
            return ("seals secrets", False)
        if "db" in df or "sqlite" in df:
            return ("persists state", True)
        if "ip-list" in df or "lists" in df:
            return ("updates lists", False)
        if dst.layer == "data":
            return ("loads config", False)
        if src.layer == "ui":
            return ("requests data", False)
        if src.layer == "entry":
            return ("invokes module", False)
        return ("calls module", False)

    def _select_curated_cards(
        self,
        files: list[RepoFileInfo],
        file_edges: list[tuple[str, str, str, bool]],
        active_layers: set[str],
        repo_short: str,
    ) -> tuple[list[dict[str, Any]], dict[str, str]]:
        degree: Counter[str] = Counter()
        for s, d, _, _ in file_edges:
            degree[s] += 2
            degree[d] += 3

        dir_files: dict[str, list[RepoFileInfo]] = defaultdict(list)
        for f in files:
            if "/" in f.rel_path:
                dir_files[f.rel_path.split("/")[0]].append(f)

        # Collapse data/log/list directories into clean single cards (`lists/`, `etc/`, `logs/`)
        folder_cards: list[tuple[str, str, list[RepoFileInfo]]] = []
        collapsed_dirs: set[str] = set()
        for dname, dlist in sorted(dir_files.items()):
            if dname in {"bin", "app", "src"}:
                continue
            data_ratio = sum(
                1
                for x in dlist
                if x.layer in {"data", "monitoring"}
                or x.language in {"Binary/Asset", "JSON", "Config", "Other", "Protected Secret"}
            ) / max(1, len(dlist))
            if (dname in {"lists", "logs"} and len(dlist) >= 2) or (len(dlist) >= 5 and data_ratio >= 0.75):
                dom_layer = Counter(x.layer for x in dlist).most_common(1)[0][0]
                if dom_layer in active_layers and dname != "assets":
                    collapsed_dirs.add(dname)
                    folder_cards.append((dname, dom_layer, dlist))

        # Keep explicit primary `.conf` / `.toml` card alongside `etc/` if present
        code_candidates = [
            f
            for f in files
            if not f.redacted
            and f.layer in active_layers
            and f.language not in {"Binary/Asset"}
            and Path(f.rel_path).name not in {"LICENSE", ".gitignore", "__init__.py", "VERSION", "CHANGELOG.md", "README.md"}
            and (
                (f.rel_path.split("/")[0] if "/" in f.rel_path else "") not in collapsed_dirs
                or f.ext in {".conf", ".toml"}
            )
        ]

        def score_card(f: RepoFileInfo) -> float:
            sc = float(degree[f.rel_path] * 14) + min(f.lines, 1800) * 0.16
            fn = Path(f.rel_path).name.lower()
            if "." not in fn and f.rel_path.startswith("bin/"):
                sc += 110.0
            if f.lines >= 150 and f.ext in {".py", ".ts", ".tsx", ".js", ".go", ".rs", ".cs"}:
                sc += 55.0
            if f.lines < 90 and f.ext in {".sh", ".bash"} and fn != "install.sh":
                sc -= 40.0
            if fn.startswith(("enable-", "disable-")) or "banner" in fn or "notify" in fn:
                sc -= 45.0
            if any(
                k in fn
                for k in (
                    "lookup",
                    "build-firewall",
                    "browser-policy",
                    "ip-lists",
                    ".conf",
                    "monitor",
                    "geo_cert",
                    "pqc",
                    "server.py",
                    "analyzer.py",
                    "ingestor.py",
                    "llm_architect.py",
                    "console",
                )
            ):
                sc += 65.0
            if f.layer in {"entry", "security", "core", "monitoring"}:
                sc += 18.0
            return sc

        ranked = sorted(code_candidates, key=score_card, reverse=True)
        # Balance cards per domain container (max 4 cards per domain container so boxes stay compact & crisp!)
        per_domain_cap = 3
        per_domain_count: Counter[str] = Counter()
        for _dn, d_layer, _dl in folder_cards:
            per_domain_count[d_layer] += 1

        chosen: list[RepoFileInfo] = []
        for f in ranked:
            if len(chosen) + len(folder_cards) >= self.MAX_SCENE_CARDS:
                break
            if per_domain_count[f.layer] >= (4 if f.layer in {"data", "security"} else per_domain_cap):
                continue
            per_domain_count[f.layer] += 1
            chosen.append(f)

        # Also add `etc/` custom overrides card if `etc` has >2 files and wasn't added yet
        if "etc" in dir_files and "etc" not in collapsed_dirs and "data" in active_layers and len(dir_files["etc"]) >= 3:
            folder_cards.append(("etc", "data", dir_files["etc"]))

        nodes: list[dict[str, Any]] = []
        file_to_node: dict[str, str] = {}
        idx = 1

        for f in sorted(chosen, key=lambda x: (LAYER_META[x.layer]["order"], x.rel_path)):
            nid = f"ND_{idx:02d}"
            idx += 1
            short_path = Path(f.rel_path).name if f.rel_path.count("/") <= 1 else f".../{Path(f.rel_path).name}"
            nodes.append(
                {
                    "id": nid,
                    "title": f.human_title,
                    "display_path": short_path,
                    "subtitle": f.role_hint[:40],
                    "path": f.rel_path,
                    "kind": "file",
                    "layer": f.layer,
                    "lines": f.lines,
                    "file_count": 1,
                }
            )
            file_to_node[f.rel_path] = nid

        for dname, dom_layer, dlist in folder_cards[:4]:
            nid = f"ND_{idx:02d}"
            idx += 1
            loc_sum = sum(x.lines for x in dlist)
            nodes.append(
                {
                    "id": nid,
                    "title": humanize_component_title(dname, "", repo_short),
                    "display_path": f"{dname}/",
                    "subtitle": f"{len(dlist)} files",
                    "path": dname,
                    "kind": "dir",
                    "layer": dom_layer,
                    "lines": loc_sum,
                    "file_count": len(dlist),
                }
            )
            for x in dlist:
                file_to_node.setdefault(x.rel_path, nid)

        return (nodes, file_to_node)

    def _ensure_cohesive_domain_links(
        self,
        nodes: list[dict[str, Any]],
        comp_edges_map: dict[tuple[str, str], tuple[str, bool, int]],
    ) -> None:
        by_layer: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for n in nodes:
            by_layer[n["layer"]].append(n)

        entries = by_layer.get("entry", [])
        enforcers = by_layer.get("security", []) + by_layer.get("core", [])
        datas = by_layer.get("data", [])
        monitors = by_layer.get("monitoring", []) + by_layer.get("ui", [])

        if entries and enforcers:
            e0 = entries[0]["id"]
            for enf in enforcers[:2]:
                if (e0, enf["id"]) not in comp_edges_map and (enf["id"], e0) not in comp_edges_map:
                    lbl = "reloads rules" if "firewall" in enf["path"].lower() else "manages policies"
                    comp_edges_map[(e0, enf["id"])] = (lbl, True, 3)

        if entries and datas:
            e0 = entries[0]["id"]
            for dt in datas[:2]:
                if not any(s == dt["id"] or d == dt["id"] for (s, d) in comp_edges_map):
                    lbl = "updates lists" if "list" in dt["path"].lower() else "uses settings"
                    comp_edges_map[(e0, dt["id"])] = (lbl, False, 2)

        if enforcers and datas:
            enf0 = enforcers[0]["id"]
            for dt in datas:
                if not any(d == dt["id"] for (_s, d) in comp_edges_map):
                    lbl = "reads settings" if dt["path"].endswith(".conf") else "loads overrides"
                    comp_edges_map[(enf0, dt["id"])] = (lbl, False, 2)

        if entries and monitors:
            src_m = entries[-1]["id"]
            for mon in monitors[:2]:
                if not any(d == mon["id"] for (_s, d) in comp_edges_map):
                    lbl = "searches logs" if "log" in mon["path"].lower() else "manages daemon"
                    comp_edges_map[(src_m, mon["id"])] = (lbl, True, 2)

    def _infer_top_actors(
        self,
        files: list[RepoFileInfo],
        nodes: list[dict[str, Any]],
        file_to_node: dict[str, str],
    ) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
        """Infer 1 to 3 honest top user/operator Actor spheres from real repository entrypoints."""
        entries = [n for n in nodes if n["layer"] == "entry"]
        uis = [n for n in nodes if n["layer"] == "ui"]
        cores = [n for n in nodes if n["layer"] in {"core", "security"}]

        has_admin = any(f.has_admin_priv for f in files)
        has_cli = any(f.has_cli_args for f in files) or bool(entries)
        has_web = any(f.has_web_routes for f in files) or bool(uis)

        actors: list[dict[str, str]] = []
        actor_edges: list[dict[str, Any]] = []

        primary_entry = entries[0]["id"] if entries else (cores[0]["id"] if cores else (nodes[0]["id"] if nodes else ""))
        secondary_entry = entries[1]["id"] if len(entries) > 1 else (uis[0]["id"] if uis else primary_entry)

        if has_admin and primary_entry:
            actors.append({"id": "ACT_ADMIN", "label": "Administrator"})
            actor_edges.append(
                {"source": "ACT_ADMIN", "target": primary_entry, "label": "runs commands", "dashed": False}
            )
        if has_cli and secondary_entry:
            actors.append({"id": "ACT_CLI", "label": "CLI User"})
            verb = "queries traffic" if "lookup" in (entries[1]["path"].lower() if len(entries) > 1 else "") else "runs CLI"
            actor_edges.append(
                {"source": "ACT_CLI", "target": secondary_entry, "label": verb, "dashed": False}
            )
        if has_web and (not actors or len(actors) < 2):
            web_target = uis[0]["id"] if uis else primary_entry
            if web_target:
                actors.append({"id": "ACT_WEB", "label": "Web Operator"})
                actor_edges.append(
                    {"source": "ACT_WEB", "target": web_target, "label": "opens studio", "dashed": False}
                )

        if not actors and primary_entry:
            actors.append({"id": "ACT_DEV", "label": "Developer"})
            actor_edges.append(
                {"source": "ACT_DEV", "target": primary_entry, "label": "invokes", "dashed": False}
            )

        return (actors[:3], actor_edges)

    def _build_spatial_scene(
        self,
        nodes: list[dict[str, Any]],
        edges: list[dict[str, Any]],
        actors: list[dict[str, str]],
        actor_edges: list[dict[str, Any]],
        repo_short: str,
    ) -> dict[str, Any]:
        """Organize nodes into a clean 3-tier spatial layout matching GitDiagram's 3D card map."""
        by_layer: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for n in nodes:
            by_layer[n["layer"]].append(n)

        # Merge security + core if both are small so middle tier forms one cohesive ENFORCEMENT / CORE ENGINE block
        groups: list[dict[str, Any]] = []
        if by_layer["entry"]:
            groups.append(
                {
                    "id": "GRP_OPS",
                    "title": "OPERATIONS",
                    "palette": "rose",
                    "tier": 1,
                    "slot": "center",
                    "cards": by_layer["entry"],
                }
            )

        mid_cards = by_layer["security"] + by_layer["core"]
        if mid_cards:
            mid_title = "ENFORCEMENT" if by_layer["security"] else "CORE ENGINE"
            groups.append(
                {
                    "id": "GRP_CORE",
                    "title": mid_title,
                    "palette": "sand",
                    "tier": 2,
                    "slot": "center",
                    "cards": mid_cards[:4],
                }
            )

        bottom_groups: list[dict[str, Any]] = []
        if by_layer["data"]:
            bottom_groups.append(
                {
                    "id": "GRP_DATA",
                    "title": "POLICY DATA" if by_layer["security"] else "DATA & CONFIGS",
                    "palette": "periwinkle",
                    "tier": 3,
                    "slot": "left",
                    "cards": by_layer["data"][:4],
                }
            )

        mon_ui_cards = by_layer["monitoring"] + by_layer["ui"] + by_layer["ops"]
        if mon_ui_cards:
            mon_title = (
                "MONITORING"
                if by_layer["monitoring"]
                else ("INTERFACE & WEB" if by_layer["ui"] else "AUTOMATION & TESTS")
            )
            mon_palette = "mint" if by_layer["monitoring"] else ("lilac" if by_layer["ui"] else "aqua")
            bottom_groups.append(
                {
                    "id": "GRP_MON",
                    "title": mon_title,
                    "palette": mon_palette,
                    "tier": 3,
                    "slot": "right",
                    "cards": mon_ui_cards[:4],
                }
            )

        groups.extend(bottom_groups)
        return {
            "actors": actors,
            "actor_edges": actor_edges,
            "groups": groups,
            "edges": edges,
        }

    def compile_mermaid(
        self,
        direction: str,
        nodes: list[dict[str, Any]],
        edges: list[tuple[str, str, str, int]],
        actors: list[dict[str, str]] | None = None,
        actor_edges: list[dict[str, Any]] | None = None,
    ) -> str:
        lines: list[str] = [f"flowchart {direction}"]
        for act in actors or []:
            lines.append(f'    {act["id"]}(("{_sanitize_mermaid_label(act["label"])}")):::actorSphere')

        by_layer: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for n in nodes:
            by_layer[n["layer"]].append(n)

        for layer_key, meta in sorted(LAYER_META.items(), key=lambda kv: kv[1]["order"]):
            layer_nodes = by_layer.get(layer_key, [])
            if not layer_nodes:
                continue
            sg_title = _sanitize_mermaid_label(meta["title"])
            lines.append(f'    subgraph {meta["id"]}["{sg_title}"]')
            for n in layer_nodes:
                t1 = _sanitize_mermaid_label(n["title"])
                t2 = _sanitize_mermaid_label(n["display_path"])
                lines.append(f'        {n["id"]}["{t1}<br/>{t2}"]:::{meta["class"]}')
            lines.append("    end")

        for ae in actor_edges or []:
            lbl = _sanitize_mermaid_label(ae.get("label", ""))
            lines.append(f'    {ae["source"]} -->|"{lbl}"| {ae["target"]}')

        for src_id, dst_id, lbl, _w in edges:
            clean_lbl = _sanitize_mermaid_label(lbl)[:24]
            if clean_lbl:
                lines.append(f'    {src_id} -->|"{clean_lbl}"| {dst_id}')
            else:
                lines.append(f"    {src_id} --> {dst_id}")

        lines.extend(
            [
                "    classDef actorSphere fill:#E4DFFC,stroke:#B4ACE8,stroke-width:1.5px,color:#1F1B2D;",
                "    classDef layerEntry fill:#F7DFE3,stroke:#E4B6BE,stroke-width:1.5px,color:#1F1B2D;",
                "    classDef layerSec fill:#F5E8DA,stroke:#DEC7AE,stroke-width:1.5px,color:#1F1B2D;",
                "    classDef layerCore fill:#F5E8DA,stroke:#DEC7AE,stroke-width:1.5px,color:#1F1B2D;",
                "    classDef layerData fill:#E2E9FC,stroke:#BAC8EE,stroke-width:1.5px,color:#1F1B2D;",
                "    classDef layerMon fill:#DEF2E7,stroke:#B1DBC4,stroke-width:1.5px,color:#1F1B2D;",
                "    classDef layerUi fill:#ECE2FC,stroke:#C7B3EC,stroke-width:1.5px,color:#1F1B2D;",
                "    classDef layerOps fill:#DCF1F6,stroke:#AED8E4,stroke-width:1.5px,color:#1F1B2D;",
            ]
        )
        return "\n".join(lines)

    def _resolve_reference(
        self,
        src_dir: str,
        ref: str,
        by_rel: dict[str, RepoFileInfo],
        by_basename: dict[str, list[str]],
        by_stem: dict[str, list[str]],
    ) -> str | None:
        cleaned = (ref or "").strip().split("?")[0].split("#")[0]
        if not cleaned or cleaned.startswith(("http://", "https://", "data:", "mailto:")):
            return None
        if cleaned.startswith(".") and not cleaned.startswith(("./", "../")):
            dots = len(cleaned) - len(cleaned.lstrip("."))
            rem = cleaned.lstrip(".").replace(".", "/")
            base_parts = [p for p in src_dir.split("/") if p]
            up = max(0, dots - 1)
            prefix_parts = base_parts[: max(0, len(base_parts) - up)]
            cand_base = "/".join(prefix_parts + ([rem] if rem else []))
            for cand in (f"{cand_base}.py", f"{cand_base}/__init__.py"):
                if cand in by_rel:
                    return cand
        if cleaned.startswith(("./", "../")) or "/" in cleaned:
            norm = posixpath.normpath(posixpath.join(src_dir, cleaned)).lstrip("/")
            for cand in (norm, f"{norm}.py", f"{norm}.ts", f"{norm}.tsx", f"{norm}.js"):
                if cand in by_rel:
                    return cand
            raw_norm = cleaned.lstrip("/")
            if raw_norm in by_rel:
                return raw_norm
        bname = Path(cleaned).name
        if bname in by_basename and len(by_basename[bname]) == 1:
            return by_basename[bname][0]
        if cleaned in by_stem and len(by_stem[cleaned]) == 1:
            return by_stem[cleaned][0]
        last_seg = cleaned.split(".")[-1]
        if last_seg in by_stem and len(by_stem[last_seg]) == 1:
            return by_stem[last_seg][0]
        return None

    def _build_deterministic_summary(
        self,
        display_name: str,
        total_files: int,
        total_lines: int,
        languages: list[dict[str, Any]],
        nodes: list[dict[str, Any]],
        redacted_count: int,
    ) -> str:
        top_langs = ", ".join(
            f"{item['language']} ({item['share_pct']}%)" for item in languages[:4]
        ) or "Mixed Configuration"
        sec_note = (
            f" OPSEC Shield protected {redacted_count} sensitive key/secret file(s)."
            if redacted_count
            else ""
        )
        return (
            f"{display_name} comprises {total_files:,} scanned files ({total_lines:,} LOC) "
            f"in {top_langs}, mapped across {len(nodes)} interactive components.{sec_note}"
        )
