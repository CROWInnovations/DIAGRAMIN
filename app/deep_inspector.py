# Copyright 2026 CROW Innovations
# SPDX-License-Identifier: Apache-2.0
"""Deep Codebase Intelligence, Tree-Sitter Drill-Down, Security/Health/SBOM & Exporters.

Provides:
1. Compiler-grade Tree-Sitter + Python AST file-level symbol & function call-graph
   drill-down (`inspect_file_symbols`) + folder drill-down (`inspect_directory_scene`).
2. Static Attack-Surface & Trust-Boundary Security Lens (`scan_security_surface`).
3. Tarjan Strongly-Connected-Components (SCC) Circular Import & Code-Health Heatmap.
4. Inert Lockfile/Manifest SBOM Dependency & License Compliance Scanner.
5. Multi-View Diagram Generators (`sequenceDiagram`, `erDiagram`, `Deployment Map`).
6. Pure-Python 3D Pastel SVG Renderer + Standalone Offline `.html`, `.drawio`, and
   `.excalidraw` Exporters (strictly XML/HTML/CSP escaped against XSS).
"""

from __future__ import annotations

import ast
import html
import json
import os
import re
import secrets
import tomllib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .ingestor import BINARY_EXTENSIONS, IGNORED_DIRS, is_secret_path, scrub_inline_secrets
from .security import escape_json_for_html_script, escape_xml_attr

# Probe optional prebuilt Tree-Sitter language grammars
TS_LANGUAGES: dict[str, Any] = {}
try:
    import tree_sitter
    import tree_sitter_c
    import tree_sitter_cpp
    import tree_sitter_go
    import tree_sitter_javascript
    import tree_sitter_python
    import tree_sitter_rust

    TS_LANGUAGES = {
        ".py": tree_sitter.Language(tree_sitter_python.language()),
        ".js": tree_sitter.Language(tree_sitter_javascript.language()),
        ".mjs": tree_sitter.Language(tree_sitter_javascript.language()),
        ".jsx": tree_sitter.Language(tree_sitter_javascript.language()),
        ".ts": tree_sitter.Language(tree_sitter_javascript.language()),
        ".tsx": tree_sitter.Language(tree_sitter_javascript.language()),
        ".go": tree_sitter.Language(tree_sitter_go.language()),
        ".rs": tree_sitter.Language(tree_sitter_rust.language()),
        ".c": tree_sitter.Language(tree_sitter_c.language()),
        ".h": tree_sitter.Language(tree_sitter_c.language()),
        ".cpp": tree_sitter.Language(tree_sitter_cpp.language()),
        ".cc": tree_sitter.Language(tree_sitter_cpp.language()),
        ".hpp": tree_sitter.Language(tree_sitter_cpp.language()),
    }
except Exception:
    TS_LANGUAGES = {}

SECURITY_PATTERNS: dict[str, re.Pattern[str]] = {
    "HTTP Endpoint": re.compile(
        r"(?:@(?:app|router)\.(?:get|post|put|delete|patch|websocket)|http\.HandleFunc|MapGet\(|MapPost\(|@RestController|@(?:Get|Post)Mapping|express\(\))",
        re.IGNORECASE,
    ),
    "CLI / Env Input": re.compile(
        r"(?:argparse\.ArgumentParser|sys\.argv|click\.command|typer\.Typer|os\.Args|std::env::args)",
    ),
    "Process Exec": re.compile(
        r"(?:subprocess\.(?:run|Popen|call|check_output)|os\.system\(|exec\.Command\(|std::process::Command|child_process)",
    ),
    "SQL / DB Sink": re.compile(
        r"(?:\bSELECT\s+.+\s+FROM\b|\bINSERT\s+INTO\b|\bCREATE\s+TABLE\b|\.execute\(\s*[\"'])",
        re.IGNORECASE,
    ),
    "Deserialization": re.compile(
        r"(?:pickle\.loads?\(|yaml\.load\(|marshal\.loads?\(|BinaryFormatter|\beval\()",
    ),
    "Crypto / Auth": re.compile(
        r"(?:AESGCM|MLKEM|MLDSA|Ed25519|X25519|HKDF|Argon2|bcrypt|hmac\.compare_digest|jwt\.)",
        re.IGNORECASE,
    ),
}

SQL_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"']?([A-Za-z_][A-Za-z0-9_]*)[`\"']?\s*\(([\s\S]*?)\);",
    re.IGNORECASE,
)


def _clean_label(text: str, limit: int = 44) -> str:
    cleaned = re.sub(r'["`\[\]{}<>|\\\r\n]+', " ", str(text or ""))
    return re.sub(r"\s+", " ", cleaned).strip()[:limit]


# ---------------------------------------------------------------------------
# 1. Tarjan Strongly Connected Components (Circular Imports) & Code Health
# ---------------------------------------------------------------------------
def compute_code_health(
    files: list[Any],
    file_edges: list[tuple[str, str, str, bool]],
    file_to_node: dict[str, str],
    nodes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run Tarjan's SCC algorithm in O(V + E) to detect circular imports & coupling hotspots."""
    adj: dict[str, set[str]] = defaultdict(set)
    fan_in: Counter[str] = Counter()
    fan_out: Counter[str] = Counter()
    for src, dst, _lbl, _d in file_edges:
        if src != dst:
            if dst not in adj[src]:
                adj[src].add(dst)
                fan_out[src] += 1
                fan_in[dst] += 1

    index_counter = [0]
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    def strongconnect(v: str) -> None:
        indices[v] = index_counter[0]
        lowlink[v] = index_counter[0]
        index_counter[0] += 1
        stack.append(v)
        on_stack.add(v)
        for w in adj.get(v, ()):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            scc: list[str] = []
            while True:
                w = stack.pop()
                on_stack.discard(w)
                scc.append(w)
                if w == v:
                    break
            if len(scc) > 1:
                cycles.append(sorted(scc))

    for f in files:
        if f.rel_path not in indices:
            strongconnect(f.rel_path)

    files_in_cycles = {p for cyc in cycles for p in cyc}
    node_health: dict[str, dict[str, Any]] = {}
    node_files: dict[str, list[Any]] = defaultdict(list)
    for f in files:
        nid = file_to_node.get(f.rel_path)
        if nid:
            node_files[nid].append(f)

    hotspot_count = 0
    for n in nodes:
        nid = n["id"]
        n_files = node_files.get(nid, [])
        in_cyc = any(x.rel_path in files_in_cycles for x in n_files)
        f_in = sum(fan_in[x.rel_path] for x in n_files)
        f_out = sum(fan_out[x.rel_path] for x in n_files)
        loc = n.get("lines", 0)
        is_god = (f_in >= 4 and loc >= 280) or loc >= 900
        is_orphan = (f_in == 0 and f_out == 0 and n.get("layer") not in {"entry", "data", "ops"})
        if in_cyc:
            status = "cycle"
            badge = "CIRCULAR DEP"
            hotspot_count += 1
        elif is_god:
            status = "hotspot"
            badge = f"HIGH COUPLING ({f_in} in)"
            hotspot_count += 1
        elif is_orphan:
            status = "orphan"
            badge = "ISOLATED"
        else:
            status = "healthy"
            badge = f"{loc} LOC"
        node_health[nid] = {
            "status": status,
            "badge": badge,
            "in_cycle": in_cyc,
            "fan_in": f_in,
            "fan_out": f_out,
            "lines": loc,
        }

    return {
        "cycle_count": len(cycles),
        "cycles": cycles[:10],
        "hotspot_count": hotspot_count,
        "by_node": node_health,
    }


# ---------------------------------------------------------------------------
# 2. Static Attack-Surface & Trust-Boundary Security Scanner
# ---------------------------------------------------------------------------
def scan_security_surface(
    repo_root: Path,
    files: list[Any],
    file_to_node: dict[str, str],
    nodes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Scan non-secret source files for static trust-boundary entrypoints, sinks, and crypto."""
    findings_by_node: dict[str, Counter[str]] = defaultdict(Counter)
    total_counts: Counter[str] = Counter()

    for f in files:
        if f.redacted or f.ext in BINARY_EXTENSIONS or f.size_bytes > 350_000:
            continue
        nid = file_to_node.get(f.rel_path)
        fpath = repo_root / f.rel_path
        try:
            text = fpath.read_bytes()[:120_000].decode("utf-8", errors="replace")
        except OSError:
            continue
        for label, regex in SECURITY_PATTERNS.items():
            hits = len(regex.findall(text))
            if hits > 0:
                total_counts[label] += hits
                if nid:
                    findings_by_node[nid][label] += hits

    node_security: dict[str, dict[str, Any]] = {}
    for n in nodes:
        nid = n["id"]
        counts = findings_by_node.get(nid, Counter())
        tags = [k for k, _v in counts.most_common(3)]
        if "HTTP Endpoint" in counts or "CLI / Env Input" in counts:
            role = "trust_entry"
            badge = "ENTRY BOUNDARY"
        elif "Deserialization" in counts or "Process Exec" in counts or "SQL / DB Sink" in counts:
            role = "sensitive_sink"
            badge = tags[0].upper()
        elif "Crypto / Auth" in counts:
            role = "crypto_guard"
            badge = "CRYPTO / AUTH"
        else:
            role = "internal"
            badge = ""
        node_security[nid] = {
            "role": role,
            "badge": badge,
            "tags": tags,
            "counts": dict(counts),
        }

    return {
        "summary_counts": dict(total_counts),
        "entry_nodes": sum(1 for v in node_security.values() if v["role"] == "trust_entry"),
        "sink_nodes": sum(1 for v in node_security.values() if v["role"] == "sensitive_sink"),
        "crypto_nodes": sum(1 for v in node_security.values() if v["role"] == "crypto_guard"),
        "by_node": node_security,
    }


# ---------------------------------------------------------------------------
# 3. Inert Lockfile / Manifest SBOM & License Scanner
# ---------------------------------------------------------------------------
def extract_sbom_and_license(repo_root: Path) -> dict[str, Any]:
    """Parse software dependencies and repository license statically without running package managers."""
    deps: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(name: str, ver: str, eco: str, src_file: str) -> None:
        clean_n = re.sub(r"[^A-Za-z0-9_./@-]+", "", name.strip())[:80]
        if not clean_n or (eco, clean_n.lower()) in seen:
            return
        seen.add((eco, clean_n.lower()))
        deps.append(
            {
                "name": clean_n,
                "version": _clean_label(ver or "*", 32),
                "ecosystem": eco,
                "manifest": src_file,
            }
        )

    # 1. requirements.txt
    req_txt = repo_root / "requirements.txt"
    if req_txt.is_file() and not req_txt.is_symlink():
        for ln in req_txt.read_text(encoding="utf-8", errors="replace").splitlines()[:250]:
            s = ln.strip()
            if not s or s.startswith(("#", "-")):
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*([<>=!~].+)?$", s)
            if m:
                _add(m.group(1), (m.group(2) or "*").strip(), "PyPI", "requirements.txt")

    # 2. pyproject.toml
    pyproj = repo_root / "pyproject.toml"
    if pyproj.is_file() and not pyproj.is_symlink():
        try:
            tdata = tomllib.loads(pyproj.read_text(encoding="utf-8", errors="replace"))
            for item in tdata.get("project", {}).get("dependencies", [])[:200]:
                m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", str(item).strip())
                if m:
                    _add(m.group(1), m.group(2) or "*", "PyPI", "pyproject.toml")
        except Exception:
            pass

    # 3. package.json
    pkg_json = repo_root / "package.json"
    if pkg_json.is_file() and not pkg_json.is_symlink():
        try:
            pdata = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
            for sec in ("dependencies", "devDependencies"):
                block = pdata.get(sec)
                if isinstance(block, dict):
                    for k, v in list(block.items())[:150]:
                        _add(str(k), str(v), "npm", "package.json")
        except Exception:
            pass

    # 4. Cargo.toml
    cargo = repo_root / "Cargo.toml"
    if cargo.is_file() and not cargo.is_symlink():
        try:
            cdata = tomllib.loads(cargo.read_text(encoding="utf-8", errors="replace"))
            block = cdata.get("dependencies", {})
            if isinstance(block, dict):
                for k, v in list(block.items())[:150]:
                    ver = v.get("version", "*") if isinstance(v, dict) else str(v)
                    _add(str(k), str(ver), "Crates.io", "Cargo.toml")
        except Exception:
            pass

    # 5. go.mod
    gomod = repo_root / "go.mod"
    if gomod.is_file() and not gomod.is_symlink():
        for ln in gomod.read_text(encoding="utf-8", errors="replace").splitlines()[:250]:
            s = ln.strip()
            m = re.match(r"^([a-zA-Z0-9_.-]+/[a-zA-Z0-9_./-]+)\s+(v[0-9A-Za-z.+_-]+)", s)
            if m:
                _add(m.group(1), m.group(2), "Go", "go.mod")

    # Detect repository license
    detected_license = "Unspecified"
    license_posture = "unknown"
    for lic_name in ("LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING"):
        lf = repo_root / lic_name
        if lf.is_file() and not lf.is_symlink():
            head = lf.read_text(encoding="utf-8", errors="replace")[:4000]
            if "Apache License" in head and "Version 2.0" in head:
                detected_license = "Apache-2.0"
                license_posture = "permissive_patent_protected"
            elif "MIT License" in head or "Permission is hereby granted, free of charge" in head:
                detected_license = "MIT"
                license_posture = "permissive"
            elif "BSD" in head and "Redistribution and use" in head:
                detected_license = "BSD"
                license_posture = "permissive"
            elif "GNU AFFERO GENERAL PUBLIC" in head:
                detected_license = "AGPL-3.0"
                license_posture = "strong_copyleft"
            elif "GNU GENERAL PUBLIC LICENSE" in head:
                detected_license = "GPL"
                license_posture = "copyleft"
            elif "Mozilla Public License" in head:
                detected_license = "MPL-2.0"
                license_posture = "weak_copyleft"
            else:
                detected_license = "Custom License"
                license_posture = "custom"
            break

    by_eco = Counter(d["ecosystem"] for d in deps)
    return {
        "repository_license": detected_license,
        "license_posture": license_posture,
        "has_notice_file": (repo_root / "NOTICE").is_file(),
        "total_dependencies": len(deps),
        "package_count": len(deps),
        "ecosystems": dict(by_eco),
        "packages": deps[:180],
    }


# ---------------------------------------------------------------------------
# 4. Multi-View Diagram Generators (Sequence, Database ER, Deployment)
# ---------------------------------------------------------------------------
def build_extra_diagrams(
    repo_root: Path,
    files: list[Any],
    scene: dict[str, Any],
    node_map: dict[str, dict[str, Any]],
) -> dict[str, str]:
    """Generate real Sequence, Entity-Relationship (ER), and Deployment Mermaid views."""
    # A. Request / Execution Sequence Diagram
    seq_lines = ["sequenceDiagram", "    autonumber"]
    actors = scene.get("actors", [])
    for a in actors[:2]:
        seq_lines.append(f'    actor {a["id"]} as {_clean_label(a["label"], 22)}')
    ordered_nodes = list(node_map.values())[:10]
    declared_ids: set[str] = {a["id"] for a in actors[:2]}
    for n in ordered_nodes:
        declared_ids.add(n["id"])
        seq_lines.append(f'    participant {n["id"]} as {_clean_label(n["title"], 24)}')
    for ae in scene.get("actor_edges", [])[:4]:
        if ae["source"] in declared_ids and ae["target"] in declared_ids:
            seq_lines.append(f'    {ae["source"]}->>{ae["target"]}: {_clean_label(ae.get("label") or "invokes", 26)}')
    for e in scene.get("edges", [])[:14]:
        if e["source"] in declared_ids and e["target"] in declared_ids:
            arrow = "-->>" if e.get("dashed") else "->>"
            seq_lines.append(f'    {e["source"]}{arrow}{e["target"]}: {_clean_label(e.get("label") or "calls", 26)}')

    # B. Database / Domain Model ER Diagram
    entities: dict[str, list[tuple[str, str]]] = {}
    for f in files:
        if f.redacted or f.size_bytes > 220_000:
            continue
        if f.ext in {".sql", ".py", ".prisma"}:
            try:
                txt = (repo_root / f.rel_path).read_bytes()[:120_000].decode("utf-8", errors="replace")
            except OSError:
                continue
            for m in SQL_CREATE_TABLE_RE.finditer(txt):
                tname = re.sub(r"[^A-Za-z0-9_]", "", m.group(1))[:28]
                cols: list[tuple[str, str]] = []
                for col_ln in m.group(2).splitlines():
                    cs = col_ln.strip().rstrip(",")
                    if not cs or cs.upper().startswith(("PRIMARY", "FOREIGN", "UNIQUE", "CONSTRAINT", "INDEX", "CHECK")):
                        continue
                    cparts = cs.split()
                    if len(cparts) >= 2:
                        cname = re.sub(r"[^A-Za-z0-9_]", "", cparts[0])[:24]
                        ctype = re.sub(r"[^A-Za-z0-9_]", "", cparts[1])[:16] or "TEXT"
                        if cname:
                            cols.append((ctype, cname))
                if tname and cols:
                    entities[tname] = cols[:8]

            if f.ext == ".py" and len(entities) < 12:
                try:
                    tree = ast.parse(txt)
                    for node in tree.body:
                        if isinstance(node, ast.ClassDef):
                            bases = [ast.unparse(b) for b in node.bases] if hasattr(ast, "unparse") else []
                            is_model = any(
                                k in " ".join(bases)
                                for k in ("BaseModel", "Model", "Base", "SQLModel")
                            ) or any(
                                isinstance(d, ast.Name) and d.id == "dataclass"
                                for d in node.decorator_list
                            )
                            if not is_model:
                                continue
                            cname = re.sub(r"[^A-Za-z0-9_]", "", node.name)[:28]
                            fields: list[tuple[str, str]] = []
                            for stmt in node.body:
                                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                                    fname = re.sub(r"[^A-Za-z0-9_]", "", stmt.target.id)[:24]
                                    ftype = (
                                        re.sub(r"[^A-Za-z0-9_]", "", ast.unparse(stmt.annotation))[:16]
                                        if hasattr(ast, "unparse")
                                        else "any"
                                    )
                                    if fname and not fname.startswith("_"):
                                        fields.append((ftype or "field", fname))
                            if cname and fields:
                                entities[cname] = fields[:8]
                except Exception:
                    pass

    er_lines = ["erDiagram"]
    if entities:
        ent_names = list(entities.keys())[:10]
        for ename in ent_names:
            er_lines.append(f"    {ename} {{")
            for ftype, fname in entities[ename]:
                er_lines.append(f"        {ftype} {fname}")
            er_lines.append("    }")
        # Link entities sharing `<other>_id` foreign-key conventions
        for ename in ent_names:
            for _ft, fn in entities[ename]:
                if fn.endswith("_id"):
                    stem = fn[:-3].lower()
                    for cand in ent_names:
                        if cand != ename and cand.lower().rstrip("s") == stem.rstrip("s"):
                            er_lines.append(f"    {cand} ||--o{{ {ename} : references")
    else:
        er_lines.append("    REPOSITORY_STATE {")
        er_lines.append("        string no_sql_or_typed_models_detected")
        er_lines.append("    }")

    # C. Deployment & Build Infrastructure Flowchart
    dep_lines = ["flowchart LR"]
    infra_files = [
        f
        for f in files
        if any(
            k in f.rel_path.lower()
            for k in (
                "dockerfile",
                "docker-compose",
                ".service",
                "nginx",
                ".github/workflows",
                "cmakelists.txt",
                "makefile",
                "pyproject.toml",
                "package.json",
                "cargo.toml",
                "go.mod",
                "run-local.sh",
                "install.sh",
            )
        )
    ][:12]
    dep_lines.append('    HOST["Local / Target Runtime"]:::layerCore')
    if infra_files:
        for idx, inf in enumerate(infra_files, start=1):
            iid = f"INF_{idx:02d}"
            dep_lines.append(f'    {iid}["{_clean_label(Path(inf.rel_path).name, 28)}<br/>{_clean_label(inf.rel_path, 32)}"]:::layerOps')
            dep_lines.append(f"    {iid} --> HOST")
    else:
        dep_lines.append('    SRC["Source Tree"]:::layerEntry --> HOST')
    dep_lines.append("    classDef layerCore fill:#E2E9FC,stroke:#BAC8EE,stroke-width:1.5px,color:#1F1B2D;")
    dep_lines.append("    classDef layerOps fill:#DCF1F6,stroke:#AED8E4,stroke-width:1.5px,color:#1F1B2D;")
    dep_lines.append("    classDef layerEntry fill:#F7DFE3,stroke:#E4B6BE,stroke-width:1.5px,color:#1F1B2D;")

    return {
        "sequence_mermaid": "\n".join(seq_lines),
        "er_mermaid": "\n".join(er_lines),
        "deploy_mermaid": "\n".join(dep_lines),
    }


# ---------------------------------------------------------------------------
# 5. Tree-Sitter + Python AST 3-Level File & Directory Drill-Down
# ---------------------------------------------------------------------------
def inspect_file_symbols(repo_root: Path, rel_path: str) -> dict[str, Any]:
    """Build a Level-3 3D Pastel Scene of classes, functions, and internal calls inside a file."""
    clean_rel = rel_path.replace("\\", "/").strip("/")
    if is_secret_path(clean_rel):
        raise PermissionError("Secret/key files cannot be symbol-drilled")
    fpath = (repo_root / clean_rel).resolve()
    if repo_root.resolve() not in fpath.parents and fpath != repo_root.resolve():
        raise PermissionError("Path escapes repository root")
    if not fpath.is_file() or fpath.is_symlink():
        raise FileNotFoundError(f"File not found: {clean_rel}")

    raw = fpath.read_bytes()[:256_000]
    text = scrub_inline_secrets(raw.decode("utf-8", errors="replace"))
    ext = fpath.suffix.lower()

    symbols: list[dict[str, Any]] = []
    calls_by_sym: dict[str, set[str]] = defaultdict(set)

    if ext == ".py":
        try:
            tree = ast.parse(text)
            for node in tree.body:
                if isinstance(node, ast.ClassDef):
                    methods = [n.name for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
                    symbols.append(
                        {
                            "name": node.name,
                            "kind": "class",
                            "line": node.lineno,
                            "detail": f"class · {len(methods)} methods (L{node.lineno})",
                            "body_node": node,
                        }
                    )
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    kind = "private" if node.name.startswith("_") else "function"
                    symbols.append(
                        {
                            "name": node.name,
                            "kind": kind,
                            "line": node.lineno,
                            "detail": f"def · L{node.lineno}",
                            "body_node": node,
                        }
                    )
            known_names = {s["name"] for s in symbols}
            for s in symbols:
                bnode = s.pop("body_node", None)
                if bnode is not None:
                    for sub in ast.walk(bnode):
                        if isinstance(sub, ast.Call):
                            callee = ""
                            if isinstance(sub.func, ast.Name):
                                callee = sub.func.id
                            elif isinstance(sub.func, ast.Attribute):
                                callee = sub.func.attr
                            if callee in known_names and callee != s["name"]:
                                calls_by_sym[s["name"]].add(callee)
        except SyntaxError:
            pass

    elif ext in TS_LANGUAGES:
        try:
            import tree_sitter

            parser = tree_sitter.Parser(TS_LANGUAGES[ext])
            tree_ts = parser.parse(text.encode("utf-8"))
            def_types = {
                "function_definition",
                "function_declaration",
                "method_definition",
                "method_declaration",
                "function_item",
                "class_declaration",
                "struct_specifier",
                "struct_item",
                "type_declaration",
            }

            def walk_ts(n: Any, depth: int = 0) -> None:
                if len(symbols) >= 20 or depth > 4:
                    return
                if n.type in def_types:
                    name_node = n.child_by_field_name("name") or n.child_by_field_name("declarator")
                    sname = (
                        text.encode("utf-8")[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="replace")
                        if name_node
                        else n.type
                    )
                    sname = re.sub(r"\(.*$", "", sname).strip("*& ")[:32]
                    if sname:
                        kind = "class" if any(k in n.type for k in ("class", "struct", "type")) else "function"
                        line_no = n.start_point[0] + 1
                        body_txt = text.encode("utf-8")[n.start_byte : n.end_byte].decode("utf-8", errors="replace")
                        symbols.append(
                            {
                                "name": sname,
                                "kind": kind,
                                "line": line_no,
                                "detail": f"{kind} · L{line_no}",
                                "body_txt": body_txt,
                            }
                        )
                for ch in n.children:
                    walk_ts(ch, depth + 1)

            walk_ts(tree_ts.root_node, 0)
            known_names = {s["name"] for s in symbols}
            for s in symbols:
                btxt = s.pop("body_txt", "")
                for cand in known_names:
                    if cand != s["name"] and re.search(rf"\b{re.escape(cand)}\s*\(", btxt):
                        calls_by_sym[s["name"]].add(cand)
        except Exception:
            pass

    if not symbols:
        # Clean regex symbol fallback for Shell, C#, Java, Kotlin, SQL, etc.
        sym_re = re.compile(
            r"^\s*(?:(?:public|private|protected|internal|static|async|export)\s+)*(?:class|interface|struct|def|function|fn|func)\s+([A-Za-z_][A-Za-z0-9_]*)",
            re.MULTILINE,
        )
        for idx_ln, ln in enumerate(text.splitlines(), start=1):
            m = sym_re.match(ln)
            if m and len(symbols) < 18:
                sname = m.group(1)
                kind = "class" if "class " in ln or "struct " in ln or "interface " in ln else "function"
                symbols.append(
                    {"name": sname, "kind": kind, "line": idx_ln, "detail": f"{kind} · L{idx_ln}"}
                )

    symbols = symbols[:16]
    cards_by_tier: dict[str, list[dict[str, Any]]] = defaultdict(list)
    sym_id_by_name: dict[str, str] = {}
    drill_node_map: dict[str, dict[str, Any]] = {}

    for idx, s in enumerate(symbols, start=1):
        fid = f"FN_{idx:02d}"
        sym_id_by_name[s["name"]] = fid
        bucket = "classes" if s["kind"] == "class" else ("helpers" if s["kind"] == "private" else "functions")
        card = {
            "id": fid,
            "title": s["name"][:26],
            "display_path": s["detail"],
            "path": clean_rel,
            "line": s["line"],
            "kind": "symbol",
            "layer": "core",
            "lines": 0,
            "file_count": 1,
        }
        cards_by_tier[bucket].append(card)
        drill_node_map[fid] = {
            "id": fid,
            "title": s["name"],
            "subtitle": s["detail"],
            "path": clean_rel,
            "line": s["line"],
            "kind": "file",
            "layer": "core",
            "layer_title": "FILE SYMBOLS",
            "lines": s["line"],
            "file_count": 1,
            "incoming": [],
            "outgoing": [],
        }

    groups = []
    if cards_by_tier["classes"]:
        groups.append({"id": "GRP_CLS", "title": "TYPES & CLASSES", "palette": "rose", "tier": 1, "slot": "center", "cards": cards_by_tier["classes"][:4]})
    if cards_by_tier["functions"]:
        groups.append({"id": "GRP_FNS", "title": "PUBLIC FUNCTIONS", "palette": "sand", "tier": 2, "slot": "center", "cards": cards_by_tier["functions"][:6]})
    if cards_by_tier["helpers"]:
        groups.append({"id": "GRP_HLP", "title": "INTERNAL HELPERS", "palette": "mint", "tier": 3, "slot": "center", "cards": cards_by_tier["helpers"][:6]})
    if not groups:
        groups.append(
            {
                "id": "GRP_FILE",
                "title": Path(clean_rel).name.upper(),
                "palette": "periwinkle",
                "tier": 1,
                "slot": "center",
                "cards": [
                    {
                        "id": "FN_01",
                        "title": Path(clean_rel).name,
                        "display_path": f"{text.count(chr(10)) + 1} lines",
                        "path": clean_rel,
                        "line": 1,
                        "kind": "file",
                    }
                ],
            }
        )

    edges = []
    for caller_name, callees in calls_by_sym.items():
        sid = sym_id_by_name.get(caller_name)
        for callee_name in sorted(callees):
            tid = sym_id_by_name.get(callee_name)
            if sid and tid and sid != tid and len(edges) < 18:
                edges.append({"source": sid, "target": tid, "label": "calls", "dashed": False})

    first_target = groups[0]["cards"][0]["id"]
    return {
        "level": "file_symbols",
        "path": clean_rel,
        "symbol_count": len(symbols),
        "scene": {
            "actors": [{"id": "ACT_CALLER", "label": Path(clean_rel).name[:18]}],
            "actor_edges": [{"source": "ACT_CALLER", "target": first_target, "label": "defines", "dashed": False}],
            "groups": groups,
            "edges": edges,
        },
        "node_map": drill_node_map,
    }


def inspect_directory_scene(repo_root: Path, rel_dir: str) -> dict[str, Any]:
    """Build a Level-2 3D Pastel Scene of files & subfolders inside a clicked directory card."""
    clean_dir = rel_dir.replace("\\", "/").strip("/")
    dpath = (repo_root / clean_dir).resolve() if clean_dir else repo_root.resolve()
    if dpath != repo_root.resolve() and repo_root.resolve() not in dpath.parents:
        raise PermissionError("Directory escapes repository root")
    if not dpath.is_dir() or dpath.is_symlink():
        raise FileNotFoundError(f"Directory not found: {clean_dir}")

    sub_dirs = []
    code_files = []
    data_files = []
    for item in sorted(dpath.iterdir(), key=lambda p: p.name.lower()):
        if item.name in IGNORED_DIRS or item.name.startswith(".") or item.is_symlink():
            continue
        irel = item.relative_to(repo_root.resolve()).as_posix()
        if item.is_dir():
            sub_dirs.append((item.name, irel))
        elif is_secret_path(irel):
            continue
        elif item.suffix.lower() in {".json", ".yaml", ".yml", ".toml", ".conf", ".txt", ".tsv", ".sql", ".md"}:
            data_files.append((item.name, irel, item.stat().st_size))
        else:
            code_files.append((item.name, irel, item.stat().st_size))

    drill_map: dict[str, dict[str, Any]] = {}
    idx = 1

    def make_cards(items: list[Any], kind: str) -> list[dict[str, Any]]:
        nonlocal idx
        out = []
        for tup in items[:6]:
            cid = f"ND_SUB_{idx:02d}"
            idx += 1
            name, path_s = tup[0], tup[1]
            sub = "subdirectory" if kind == "dir" else f"{tup[2]:,} B"
            out.append({"id": cid, "title": name[:24], "display_path": sub, "path": path_s, "kind": kind})
            drill_map[cid] = {
                "id": cid,
                "title": name,
                "subtitle": sub,
                "path": path_s,
                "kind": kind,
                "layer": "core",
                "layer_title": clean_dir or "ROOT",
                "lines": 0,
                "file_count": 1,
                "incoming": [],
                "outgoing": [],
            }
        return out

    groups = []
    if code_files:
        groups.append({"id": "GRP_DCODE", "title": "MODULES & SCRIPTS", "palette": "sand", "tier": 1, "slot": "center", "cards": make_cards(code_files, "file")})
    if data_files:
        groups.append({"id": "GRP_DDATA", "title": "CONFIGS & DATA", "palette": "periwinkle", "tier": 2, "slot": "left", "cards": make_cards(data_files, "file")})
    if sub_dirs:
        groups.append({"id": "GRP_DDIRS", "title": "SUBDIRECTORIES", "palette": "mint", "tier": 2, "slot": "right", "cards": make_cards(sub_dirs, "dir")})
    if not groups:
        groups.append({"id": "GRP_EMPTY", "title": (clean_dir or "FOLDER").upper(), "palette": "lilac", "tier": 1, "slot": "center", "cards": [{"id": "ND_SUB_01", "title": clean_dir or "/", "display_path": "empty", "path": clean_dir, "kind": "dir"}]})

    first_id = groups[0]["cards"][0]["id"]
    return {
        "level": "directory",
        "path": clean_dir,
        "scene": {
            "actors": [{"id": "ACT_DIR", "label": (Path(clean_dir).name or "Root")[:18]}],
            "actor_edges": [{"source": "ACT_DIR", "target": first_id, "label": "contains", "dashed": False}],
            "groups": groups,
            "edges": [],
        },
        "node_map": drill_map,
    }


# ---------------------------------------------------------------------------
# 6. Pure-Python 3D Pastel SVG + Draw.io + Excalidraw + Standalone HTML Exporters
# ---------------------------------------------------------------------------
PALETTES_PY = {
    "rose": ("#F8E1E5", "#F3D3D9", "#E5B7C0", "#825760", "#F6E2E6", "#D2A6B0"),
    "sand": ("#FCEAD9", "#F7DBC3", "#E4BA97", "#7A573B", "#FCE8D7", "#D4AA87"),
    "periwinkle": ("#E1E8FC", "#D5DFFA", "#B7C7EF", "#526391", "#E7EEFC", "#A7B9E6"),
    "mint": ("#D8F5E2", "#C7EED5", "#9ED6B3", "#3E6F52", "#DFF6E7", "#8EC7A4"),
    "lilac": ("#EAE0FE", "#DECFFE", "#BFA9F2", "#5D458E", "#EDE4FE", "#AD96E4"),
    "aqua": ("#DCF1F6", "#CFEAF1", "#ADD6E2", "#4A7583", "#E4F4F8", "#9CC8D6"),
}


def _compute_py_layout(scene: dict[str, Any]) -> dict[str, Any]:
    CARD_W, CARD_H, PAD_X, PAD_TOP, PAD_BOT, GAP_X, GAP_Y = 192, 56, 22, 38, 22, 18, 44
    laid_groups = []
    for g in scene.get("groups", []):
        cards = g.get("cards", [])
        n = len(cards)
        rows = [cards] if n <= 2 else ([cards[:2], cards[2:3]] if n == 3 else [cards[:3], cards[3:]])
        max_cols = max((len(r) for r in rows), default=1)
        gw = PAD_X * 2 + max_cols * CARD_W + (max_cols - 1) * GAP_X
        gh = PAD_TOP + len(rows) * CARD_H + (len(rows) - 1) * GAP_Y + PAD_BOT
        rel_cards = []
        for r_idx, r_cards in enumerate(rows):
            rw = len(r_cards) * CARD_W + (len(r_cards) - 1) * GAP_X
            sx = (gw - rw) / 2.0
            ry = PAD_TOP + r_idx * (CARD_H + GAP_Y)
            for c_idx, c in enumerate(r_cards):
                rel_cards.append({**c, "rel_x": sx + c_idx * (CARD_W + GAP_X), "rel_y": ry, "w": CARD_W, "h": CARD_H})
        laid_groups.append({**g, "w": gw, "h": gh, "rel_cards": rel_cards})

    t1 = [g for g in laid_groups if g.get("tier") == 1]
    t2 = [g for g in laid_groups if g.get("tier") == 2]
    t3 = [g for g in laid_groups if g.get("tier", 3) >= 3]
    w1 = sum(g["w"] for g in t1) + max(0, len(t1) - 1) * 48
    w2 = sum(g["w"] for g in t2) + max(0, len(t2) - 1) * 48
    w3 = sum(g["w"] for g in t3) + max(0, len(t3) - 1) * 110
    canvas_w = max(1060.0, max(w1, w2 + 240, w3) + 140)
    cx = canvas_w / 2.0

    cy = 34.0
    actors = []
    raw_acts = scene.get("actors", [])
    for idx, a in enumerate(raw_acts):
        span = (len(raw_acts) - 1) * 136.0
        actors.append({**a, "cx": cx - span / 2.0 + idx * 136.0, "cy": cy + 40.0, "r": 40.0})
    if actors:
        cy += 146.0

    placed_groups = []
    card_boxes: dict[str, dict[str, Any]] = {}

    def place(row: list[dict[str, Any]], gap: float) -> float:
        nonlocal cy
        if not row:
            return 0.0
        rw = sum(g["w"] for g in row) + (len(row) - 1) * gap
        gx = cx - rw / 2.0
        mh = 0.0
        for g in row:
            pg = {**g, "x": gx, "y": cy}
            mh = max(mh, g["h"])
            for rc in g["rel_cards"]:
                ax, ay = gx + rc["rel_x"], cy + rc["rel_y"]
                card_boxes[rc["id"]] = {
                    **rc,
                    "palette": g.get("palette", "periwinkle"),
                    "x": ax,
                    "y": ay,
                    "cx": ax + rc["w"] / 2.0,
                    "cy": ay + rc["h"] / 2.0,
                }
            placed_groups.append(pg)
            gx += g["w"] + gap
        return mh

    h1 = place(t1, 48.0)
    if h1:
        cy += h1 + 84.0
    h2 = place(t2, 48.0)
    if h2:
        cy += h2 + 96.0
    h3 = place(t3, 110.0)
    return {
        "width": int(canvas_w),
        "height": int(max(560.0, cy + h3 + 56.0)),
        "actors": actors,
        "groups": placed_groups,
        "cards": card_boxes,
    }


def render_3d_svg_python(scene: dict[str, Any]) -> str:
    """Pure-Python 3D Pastel SVG compiler for Headless CLI & Onboarding Pack exports."""
    L = _compute_py_layout(scene)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {L["width"]} {L["height"]}" width="{L["width"]}" height="{L["height"]}">',
        "<defs>",
        '<linearGradient id="actG" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="#FAF8FF"/><stop offset="55%" stop-color="#E5E0FC"/><stop offset="100%" stop-color="#CBC2F4"/></linearGradient>',
    ]
    for key, (gt, gb, _gbr, _gti, cb, _cl) in PALETTES_PY.items():
        out.append(f'<linearGradient id="gg-{key}" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="{gt}"/><stop offset="100%" stop-color="{gb}"/></linearGradient>')
        out.append(f'<linearGradient id="gc-{key}" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="#FFFFFF"/><stop offset="100%" stop-color="{cb}"/></linearGradient>')
    out.append("</defs>")
    out.append(f'<rect width="{L["width"]}" height="{L["height"]}" rx="20" fill="#F6F1FD"/>')

    for g in L["groups"]:
        pk = g.get("palette", "periwinkle")
        if pk not in PALETTES_PY:
            pk = "periwinkle"
        _gt, _gb, gbr, gti, _cb, _cl = PALETTES_PY[pk]
        out.append(f'<rect x="{g["x"]:.1f}" y="{g["y"]:.1f}" width="{g["w"]:.1f}" height="{g["h"]:.1f}" rx="16" fill="url(#gg-{pk})" stroke="{gbr}" stroke-width="1.4"/>')
        out.append(f'<text x="{g["x"] + g["w"] / 2:.1f}" y="{g["y"] + 21:.1f}" text-anchor="middle" fill="{gti}" font-size="11" font-weight="700" font-family="Inter,Segoe UI,sans-serif">{html.escape(g.get("title", "").upper())}</text>')

    act_map = {a["id"]: a for a in L["actors"]}
    for ae in scene.get("actor_edges", []):
        a = act_map.get(ae.get("source", ""))
        c = L["cards"].get(ae.get("target", ""))
        if a and c:
            ym = (a["cy"] + a["r"] + c["y"]) / 2.0
            out.append(f'<path d="M {a["cx"]:.1f} {a["cy"] + a["r"]:.1f} L {a["cx"]:.1f} {ym:.1f} L {c["cx"]:.1f} {ym:.1f} L {c["cx"]:.1f} {c["y"]:.1f}" fill="none" stroke="#887E9E" stroke-width="1.5"/>')

    for e in scene.get("edges", []):
        sc = L["cards"].get(e.get("source", ""))
        tc = L["cards"].get(e.get("target", ""))
        if sc and tc:
            y1, y2 = sc["y"] + sc["h"], tc["y"]
            ym = (y1 + y2) / 2.0
            dash = ' stroke-dasharray="4 4"' if e.get("dashed") else ""
            out.append(f'<path d="M {sc["cx"]:.1f} {y1:.1f} L {sc["cx"]:.1f} {ym:.1f} L {tc["cx"]:.1f} {ym:.1f} L {tc["cx"]:.1f} {y2:.1f}" fill="none" stroke="#887E9E" stroke-width="1.5"{dash}/>')

    for a in L["actors"]:
        out.append(f'<circle cx="{a["cx"]:.1f}" cy="{a["cy"] + 2:.1f}" r="{a["r"]:.0f}" fill="#B3A8E6"/>')
        out.append(f'<circle cx="{a["cx"]:.1f}" cy="{a["cy"]:.1f}" r="{a["r"]:.0f}" fill="url(#actG)" stroke="#B6ACE8" stroke-width="1.5"/>')
        out.append(f'<text x="{a["cx"]:.1f}" y="{a["cy"] + 4:.1f}" text-anchor="middle" fill="#221E33" font-size="11.5" font-weight="700" font-family="Inter,Segoe UI,sans-serif">{html.escape(a.get("label", ""))}</text>')

    for c in L["cards"].values():
        pk = c.get("palette", "periwinkle")
        if pk not in PALETTES_PY:
            pk = "periwinkle"
        _gt, _gb, gbr, _gti, _cb, clip = PALETTES_PY[pk]
        out.append(f'<rect x="{c["x"]:.1f}" y="{c["y"] + 3:.1f}" width="{c["w"]:.1f}" height="{c["h"]:.1f}" rx="11" fill="{clip}"/>')
        out.append(f'<rect x="{c["x"]:.1f}" y="{c["y"]:.1f}" width="{c["w"]:.1f}" height="{c["h"]:.1f}" rx="11" fill="url(#gc-{pk})" stroke="{gbr}" stroke-width="1.2"/>')
        out.append(f'<text x="{c["x"] + 14:.1f}" y="{c["y"] + 24:.1f}" fill="#1F1B2E" font-size="12.4" font-weight="700" font-family="Inter,Segoe UI,sans-serif">{html.escape(str(c.get("title", ""))[:24])}</text>')
        out.append(f'<text x="{c["x"] + 14:.1f}" y="{c["y"] + 42:.1f}" fill="#655E7A" font-size="11" font-family="Consolas,monospace">{html.escape(str(c.get("display_path", ""))[:25])}</text>')

    out.append("</svg>")
    return "\n".join(out)


def export_drawio_xml(scene: dict[str, Any], repo_name: str) -> str:
    """Export 3D scene as an editable Draw.io (`.drawio` mxGraphModel) XML document."""
    L = _compute_py_layout(scene)
    cells = [
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>',
    ]
    for g in L["groups"]:
        pk = g.get("palette", "periwinkle")
        gt, _gb, gbr, _gti, _cb, _cl = PALETTES_PY.get(pk, PALETTES_PY["periwinkle"])
        gid = escape_xml_attr(g["id"])
        val = escape_xml_attr(g.get("title", ""))
        cells.append(
            f'<mxCell id="{gid}" value="{val}" style="swimlane;rounded=1;fillColor={gt};strokeColor={gbr};fontStyle=1;" vertex="1" parent="1">'
            f'<mxGeometry x="{int(g["x"])}" y="{int(g["y"])}" width="{int(g["w"])}" height="{int(g["h"])}" as="geometry"/></mxCell>'
        )
    for a in L["actors"]:
        aid = escape_xml_attr(a["id"])
        aval = escape_xml_attr(a.get("label", ""))
        cells.append(
            f'<mxCell id="{aid}" value="{aval}" style="ellipse;whiteSpace=wrap;html=1;fillColor=#E5E0FC;strokeColor=#B6ACE8;fontStyle=1;" vertex="1" parent="1">'
            f'<mxGeometry x="{int(a["cx"] - a["r"])}" y="{int(a["cy"] - a["r"])}" width="{int(a["r"] * 2)}" height="{int(a["r"] * 2)}" as="geometry"/></mxCell>'
        )
    for cid, c in L["cards"].items():
        ecid = escape_xml_attr(cid)
        cval = escape_xml_attr(f"{c.get('title', '')}\n{c.get('display_path', '')}")
        cells.append(
            f'<mxCell id="{ecid}" value="{cval}" style="rounded=1;whiteSpace=wrap;fillColor=#FFFFFF;strokeColor=#BAC8EE;shadow=1;" vertex="1" parent="1">'
            f'<mxGeometry x="{int(c["x"])}" y="{int(c["y"])}" width="{int(c["w"])}" height="{int(c["h"])}" as="geometry"/></mxCell>'
        )
    e_idx = 1
    for e in list(scene.get("actor_edges", [])) + list(scene.get("edges", [])):
        s = escape_xml_attr(e.get("source", ""))
        t = escape_xml_attr(e.get("target", ""))
        lbl = escape_xml_attr(e.get("label", ""))
        dash = "dashed=1;" if e.get("dashed") else ""
        cells.append(
            f'<mxCell id="EDG_{e_idx}" value="{lbl}" style="edgeStyle=orthogonalEdgeStyle;rounded=1;{dash}strokeColor=#887E9E;" edge="1" parent="1" source="{s}" target="{t}">'
            f'<mxGeometry relative="1" as="geometry"/></mxCell>'
        )
        e_idx += 1

    rname = escape_xml_attr(repo_name)
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<mxfile host="DIAGRAMIN" version="2.0.1"><diagram id="arch" name="{rname}">'
        f'<mxGraphModel dx="1200" dy="900" grid="1" gridSize="10" page="1">'
        f"<root>{''.join(cells)}</root></mxGraphModel></diagram></mxfile>\n"
    )


def export_excalidraw_json(scene: dict[str, Any]) -> str:
    """Export 3D scene as an editable Excalidraw v2 JSON whiteboard file."""
    L = _compute_py_layout(scene)
    elements: list[dict[str, Any]] = []
    seed = 100

    def add_rect(eid: str, x: float, y: float, w: float, h: float, bg: str, stroke: str, label: str) -> None:
        nonlocal seed
        seed += 1
        elements.append(
            {
                "id": eid,
                "type": "rectangle",
                "x": round(x, 1),
                "y": round(y, 1),
                "width": round(w, 1),
                "height": round(h, 1),
                "angle": 0,
                "strokeColor": stroke,
                "backgroundColor": bg,
                "fillStyle": "solid",
                "strokeWidth": 2,
                "roughness": 0,
                "opacity": 100,
                "roundness": {"type": 3},
                "seed": seed,
                "version": 1,
                "isDeleted": False,
            }
        )
        if label:
            seed += 1
            elements.append(
                {
                    "id": f"{eid}_txt",
                    "type": "text",
                    "x": round(x + 12, 1),
                    "y": round(y + 12, 1),
                    "width": round(w - 24, 1),
                    "height": 32,
                    "text": label,
                    "fontSize": 14,
                    "fontFamily": 3,
                    "textAlign": "left",
                    "verticalAlign": "top",
                    "strokeColor": "#1F1B2E",
                    "backgroundColor": "transparent",
                    "seed": seed,
                    "version": 1,
                    "isDeleted": False,
                }
            )

    for g in L["groups"]:
        gt, _gb, gbr, *_ = PALETTES_PY.get(g.get("palette", "periwinkle"), PALETTES_PY["periwinkle"])
        add_rect(g["id"], g["x"], g["y"], g["w"], g["h"], gt, gbr, g.get("title", ""))

    for cid, c in L["cards"].items():
        add_rect(cid, c["x"], c["y"], c["w"], c["h"], "#FFFFFF", "#8B7EB0", f"{c.get('title', '')}\n{c.get('display_path', '')}")

    return json.dumps(
        {
            "type": "excalidraw",
            "version": 2,
            "source": "DIAGRAMIN-2.0",
            "elements": elements,
            "appState": {"viewBackgroundColor": "#F6F1FD"},
            "files": {},
        },
        indent=2,
    )


def sanitize_svg_markup(svg_markup: str) -> str:
    """Strip scripts, foreignObject/iframe embeds, inline event handlers, and javascript: URIs from SVG."""
    cleaned = re.sub(r"<\s*script[\s\S]*?<\s*/\s*script\s*>", "", svg_markup, flags=re.IGNORECASE)
    cleaned = re.sub(
        r"<\s*(?:foreignObject|iframe|object|embed)[\s\S]*?<\s*/\s*(?:foreignObject|iframe|object|embed)\s*>",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\s+on[a-z0-9_]+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"(?:javascript|vbscript|data\s*:\s*text/html)\s*:[^\"'\s>]*", "#", cleaned, flags=re.IGNORECASE)
    return cleaned


def export_standalone_html(analysis: dict[str, Any], svg_markup: str) -> str:
    """Build a self-contained single-file offline interactive `.html` diagram viewer with strict nonce CSP."""
    nonce = secrets.token_urlsafe(18)
    repo_title = html.escape(analysis.get("repo", {}).get("display_name", "Architecture Diagram"))
    summary_txt = html.escape(analysis.get("summary", ""))
    safe_node_json = escape_json_for_html_script(json.dumps(analysis.get("node_map", {})))

    clean_svg = sanitize_svg_markup(svg_markup)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; img-src data:;"/>
<title>{repo_title} — DIAGRAMIN Interactive Offline Export</title>
<style>
  body {{ margin:0; font-family:Inter,Segoe UI,system-ui,sans-serif; background:linear-gradient(180deg,#EAE0FB,#DDD0F5); height:100vh; display:flex; flex-direction:column; overflow:hidden; color:#1E1A2D; }}
  header {{ padding:12px 22px; display:flex; justify-content:space-between; align-items:center; }}
  .stage {{ flex:1; margin:0 18px 18px; border-radius:20px; background:#F7F2FE; border:1.5px solid #FFF; overflow:hidden; position:relative; cursor:grab; }}
  #layer {{ transform-origin:0 0; display:inline-block; }}
  #drawer {{ position:absolute; top:16px; right:16px; width:360px; max-height:calc(100% - 32px); overflow:auto; background:#FFF; border:1px solid #CFC2E9; border-radius:14px; padding:14px; display:none; box-shadow:0 12px 28px rgba(60,40,110,0.16); }}
</style>
</head>
<body>
<header>
  <div><strong style="font-size:19px;">{repo_title}</strong> <span style="font-size:12px;color:#6E6488;">· Offline Interactive 3D Export</span></div>
  <div style="font-size:12.5px;color:#4E4566;max-width:55%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">{summary_txt}</div>
</header>
<div class="stage" id="vp">
  <div id="layer">{clean_svg}</div>
  <aside id="drawer"><strong id="dTitle"></strong><div id="dPath" style="font-family:monospace;font-size:12px;color:#6D28D9;margin:4px 0 8px;"></div><div id="dDeps" style="font-size:12px;"></div></aside>
</div>
<script id="nodeData" type="application/json">{safe_node_json}</script>
<script nonce="{nonce}">
  const nodes = JSON.parse(document.getElementById('nodeData').textContent || '{{}}');
  let z = 0.9, px = 30, py = 20, drag = false, sx = 0, sy = 0;
  const vp = document.getElementById('vp'), ly = document.getElementById('layer'), dr = document.getElementById('drawer');
  const sync = () => ly.style.transform = `translate(${{px}}px,${{py}}px) scale(${{z}})`;
  sync();
  vp.addEventListener('wheel', e => {{ e.preventDefault(); z = Math.min(2.6, Math.max(0.25, z * (e.deltaY < 0 ? 1.1 : 0.91))); sync(); }}, {{passive:false}});
  vp.addEventListener('mousedown', e => {{ if (e.target.closest('[data-node-id]')) return; drag = true; sx = e.clientX - px; sy = e.clientY - py; }});
  window.addEventListener('mousemove', e => {{ if (!drag) return; px = e.clientX - sx; py = e.clientY - sy; sync(); }});
  window.addEventListener('mouseup', () => drag = false);
  document.querySelectorAll('[data-node-id]').forEach(g => {{
    g.style.cursor = 'pointer';
    g.addEventListener('click', () => {{
      const n = nodes[g.getAttribute('data-node-id')];
      if (!n) return;
      dr.style.display = 'block';
      document.getElementById('dTitle').textContent = n.title;
      document.getElementById('dPath').textContent = n.path + ' (' + n.layer_title + ')';
      const deps = document.getElementById('dDeps');
      deps.textContent = 'Incoming: ' + (n.incoming || []).map(i => i.title).join(', ') + ' | Outgoing: ' + (n.outgoing || []).map(o => o.title).join(', ');
    }});
  }});
</script>
</body>
</html>
"""
