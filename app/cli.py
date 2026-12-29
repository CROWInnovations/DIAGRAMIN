# Copyright 2026 CROW Innovations
# SPDX-License-Identifier: Apache-2.0
"""Headless CLI, Pre-Commit Architecture Hook Installer & PQC Attestation Verifier for DIAGRAMIN v2.0.2."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from . import __version__
from .analyzer import RepoArchitectureAnalyzer
from .crypto_vault import PqcVault
from .deep_inspector import (
    export_drawio_xml,
    export_excalidraw_json,
    export_standalone_html,
    render_3d_svg_python,
)
from .ingestor import RepoIngestor
from .security import reject_control_chars, validate_git_ref, validate_subpath


def _atomic_write_text(dest: Path, content: str, mode: int = 0o644) -> None:
    reject_control_chars(str(dest), "output_path", max_len=1024)
    if dest.exists() and dest.is_symlink():
        raise PermissionError(f"Refusing to overwrite symlink output path: {dest}")
    parent = dest.resolve().parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp_path), str(dest))
        os.chmod(str(dest), mode)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _build_markdown_doc(display_name: str, analysis: dict[str, Any]) -> str:
    stats = analysis["stats"]
    health = analysis.get("code_health", {})
    sbom = analysis.get("sbom", {})
    sec = analysis.get("security_surface", {})
    raw_langs = stats.get("languages", [])
    if isinstance(raw_langs, list):
        langs = ", ".join(
            f"{l['language']} ({l['lines']:,} LOC)"
            for l in raw_langs[:6]
            if isinstance(l, dict) and l.get("language")
        )
    else:
        langs = ""

    lines = [
        f"# {display_name} — Architecture & Security Reference",
        "",
        f"- **Generated Locally by DIAGRAMIN `v{__version__}`**",
        f"- **Scale**: {stats['total_files']:,} files · {stats['total_lines']:,} LOC · {stats['diagram_nodes']} diagram components · {stats['diagram_edges']} flows",
        f"- **Languages**: {langs or 'Mixed'}",
        f"- **Detected License**: `{sbom.get('repository_license', 'Unspecified')}` (`{sbom.get('license_posture', 'unknown')}`)",
        f"- **Code Health**: `{health.get('cycle_count', 0)}` circular import cycles · `{health.get('hotspot_count', 0)}` coupling hotspots",
        f"- **Static Security Surface**: `{sec.get('entry_nodes', 0)}` entry boundaries · `{sec.get('sink_nodes', 0)}` execution/DB sinks · `{sec.get('crypto_nodes', 0)}` crypto/auth guards",
        "",
        "## Executive Summary",
        "",
        analysis.get("summary", ""),
        "",
        "## System Architecture (Mermaid)",
        "",
        "```mermaid",
        analysis["mermaid"],
        "```",
        "",
        "## Execution Sequence (Mermaid)",
        "",
        "```mermaid",
        analysis.get("extra_diagrams", {}).get("sequence_mermaid", ""),
        "```",
        "",
        "## Component & File Ledger",
        "",
        "| Node ID | Layer | Component | Path | Scale |",
        "| :--- | :--- | :--- | :--- | ---: |",
    ]
    for nid, info in analysis["node_map"].items():
        scale = f"{info['lines']:,} LOC" if info["kind"] == "file" else f"{info['file_count']} files"
        lines.append(f"| `{nid}` | {info['layer_title']} | **{info['title']}** | `{info['path']}` | {scale} |")
    lines.append("")
    return "\n".join(lines)


def _cmd_map(args: argparse.Namespace) -> int:
    target = reject_control_chars(args.target, "target", max_len=512).strip()
    subpath = validate_subpath(args.subpath or "")
    branch = validate_git_ref(args.branch or "", allow_empty=True)
    direction = "LR" if str(args.direction).upper() == "LR" else "TD"

    data_dir = Path(args.data_dir).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    vault = PqcVault(data_dir)

    cand_path = Path(target).expanduser()
    if cand_path.exists():
        if cand_path.is_symlink():
            raise PermissionError("Symlink repository root is prohibited")
        root_real = cand_path.resolve()
        if not root_real.is_dir():
            raise ValueError(f"Target is not a directory: {target}")
        scan_path = (root_real / subpath).resolve() if subpath else root_real
        if scan_path != root_real and root_real not in scan_path.parents:
            raise PermissionError("Subpath escapes repository root")
        if not scan_path.is_dir() or scan_path.is_symlink():
            raise FileNotFoundError(f"Subpath directory not found: {subpath}")
        display_name = f"local/{root_real.name}" + (f"/{subpath}" if subpath else "")
        repo_meta = {
            "source": "local",
            "display_name": display_name,
            "slug": f"local__{root_real.name.lower()}",
            "repo": root_real.name,
            "subpath": subpath,
        }
    else:
        ingestor = RepoIngestor([Path.cwd().resolve()], data_dir)
        sec = vault.load_secrets()
        resolved = ingestor.resolve_target(
            target=target,
            source_mode="git",
            branch=branch,
            github_pat=str(sec.get("github_pat", "") or ""),
            force_refresh=bool(args.refresh),
            subpath=subpath,
            host_tokens=sec.get("host_tokens") if isinstance(sec.get("host_tokens"), dict) else {},
        )
        scan_path = resolved.scan_path
        display_name = resolved.display_name
        repo_meta = {
            "source": resolved.source,
            "display_name": resolved.display_name,
            "slug": resolved.slug,
            "repo": resolved.repo,
            "branch": resolved.branch,
            "commit_hash": resolved.commit_hash,
            "subpath": resolved.subpath,
        }

    analyzer = RepoArchitectureAnalyzer()
    analysis = analyzer.analyze(scan_path, display_name, direction=direction)
    analysis["repo"] = repo_meta
    svg_3d = render_3d_svg_python(analysis["scene"])

    written: list[str] = []
    if args.svg:
        _atomic_write_text(Path(args.svg), svg_3d)
        written.append(f"svg={args.svg}")
    if args.markdown:
        _atomic_write_text(Path(args.markdown), _build_markdown_doc(display_name, analysis))
        written.append(f"markdown={args.markdown}")
    if args.mermaid:
        _atomic_write_text(Path(args.mermaid), analysis["mermaid"] + "\n")
        written.append(f"mermaid={args.mermaid}")
    if args.drawio:
        _atomic_write_text(Path(args.drawio), export_drawio_xml(analysis["scene"], display_name))
        written.append(f"drawio={args.drawio}")
    if args.excalidraw:
        _atomic_write_text(Path(args.excalidraw), export_excalidraw_json(analysis["scene"]) + "\n")
        written.append(f"excalidraw={args.excalidraw}")
    if args.html:
        _atomic_write_text(Path(args.html), export_standalone_html(analysis, svg_3d))
        written.append(f"html={args.html}")
    if args.attestation:
        att_payload = {
            "repo": repo_meta,
            "generated_at": int(time.time()),
            "stats": analysis["stats"],
            "sbom": analysis.get("sbom", {}),
            "security_surface": {
                k: v for k, v in analysis.get("security_surface", {}).items() if k != "by_node"
            },
            "components": [
                {"id": nid, "title": info["title"], "path": info["path"], "lines": info["lines"]}
                for nid, info in analysis["node_map"].items()
            ],
        }
        signed = vault.sign_attestation_bundle(att_payload)
        _atomic_write_text(Path(args.attestation), json.dumps(signed, indent=2, sort_keys=True) + "\n")
        written.append(f"attestation={args.attestation}")
    if args.json:
        _atomic_write_text(Path(args.json), json.dumps(analysis, indent=2, ensure_ascii=False) + "\n")
        written.append(f"json={args.json}")

    summary_obj = {
        "repo": display_name,
        "files": analysis["stats"]["total_files"],
        "lines": analysis["stats"]["total_lines"],
        "nodes": analysis["stats"]["diagram_nodes"],
        "cycles": analysis["code_health"]["cycle_count"],
        "sbom_packages": analysis["sbom"]["package_count"],
        "outputs": written,
    }
    print(json.dumps(summary_obj))
    return 0


def _cmd_verify_attestation(args: argparse.Namespace) -> int:
    bundle_path = Path(reject_control_chars(args.bundle, "bundle", 1024)).resolve()
    if not bundle_path.is_file() or bundle_path.is_symlink():
        print(json.dumps({"valid": False, "error": "Bundle file not found"}), file=sys.stderr)
        return 1
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    vault = PqcVault(Path(args.data_dir).resolve())
    ok = vault.verify_attestation_bundle(bundle)
    print(json.dumps({"valid": ok, "sig_alg": bundle.get("sig_alg", "")}))
    return 0 if ok else 1


def _cmd_install_hook(args: argparse.Namespace) -> int:
    repo_dir = Path(reject_control_chars(args.repo_dir, "repo_dir", 1024)).expanduser()
    if repo_dir.is_symlink() or not repo_dir.is_dir():
        raise ValueError("Target must be a valid non-symlink Git repository directory")
    git_dir = repo_dir.resolve() / ".git"
    if not git_dir.is_dir() or git_dir.is_symlink():
        raise ValueError(f"No .git directory found inside {repo_dir}")

    rel_docs = validate_subpath(args.docs_dir or "docs/architecture") or "docs/architecture"
    hook_path = git_dir / "hooks" / "pre-commit"
    if hook_path.exists() and not args.force:
        raise FileExistsError(f"Pre-commit hook already exists at {hook_path} (pass --force to replace)")

    diagramin_root = Path(__file__).resolve().parent.parent
    py_bin = Path(sys.executable).resolve()

    hook_script = (
        "#!/usr/bin/env bash\n"
        "# Auto-generated by DIAGRAMIN v2.0.2 — keeps local architecture docs synchronized\n"
        "set -euo pipefail\n"
        'REPO_TOP="$(git rev-parse --show-toplevel)"\n'
        f'PYTHONPATH={json.dumps(str(diagramin_root))} {json.dumps(str(py_bin))} -m app.cli map "$REPO_TOP" \\\n'
        f'  --svg "$REPO_TOP/{rel_docs}/diagram-3d.svg" \\\n'
        f'  --markdown "$REPO_TOP/{rel_docs}/ARCHITECTURE.md" >/dev/null\n'
        f'git add -- "$REPO_TOP/{rel_docs}/diagram-3d.svg" "$REPO_TOP/{rel_docs}/ARCHITECTURE.md"\n'
    )
    _atomic_write_text(hook_path, hook_script, mode=0o755)
    print(json.dumps({"installed_hook": str(hook_path), "docs_dir": rel_docs}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    base_data = os.environ.get(
        "DIAGRAMIN_DATA_DIR", str(Path(__file__).resolve().parent.parent / "data")
    )
    parser = argparse.ArgumentParser(
        prog="diagramin",
        description="DIAGRAMIN v2.0.2 — 100% Local 3D Repository Architecture CLI & PQC Attestation Tool",
    )
    parser.add_argument("--version", action="version", version=f"DIAGRAMIN {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_map = sub.add_parser("map", help="Analyze a local path or Git repo and export 3D diagrams/docs")
    p_map.add_argument("target", help="Local folder path or owner/repo / HTTPS Git URL")
    p_map.add_argument("--subpath", default="", help="Optional monorepo subfolder scope")
    p_map.add_argument("--branch", default="", help="Optional Git branch, tag, or commit")
    p_map.add_argument("--direction", default="TD", choices=["TD", "LR"], help="Flowchart direction")
    p_map.add_argument("--refresh", action="store_true", help="Force remote Git fetch")
    p_map.add_argument("--data-dir", default=base_data, help="Local PQC vault & cache directory")
    p_map.add_argument("--svg", default="", help="Write 3D pastel SVG to file")
    p_map.add_argument("--markdown", default="", help="Write ARCHITECTURE.md reference to file")
    p_map.add_argument("--mermaid", default="", help="Write Mermaid .mmd flowchart to file")
    p_map.add_argument("--drawio", default="", help="Write editable .drawio XML to file")
    p_map.add_argument("--excalidraw", default="", help="Write editable .excalidraw JSON to file")
    p_map.add_argument("--html", default="", help="Write standalone offline interactive .html to file")
    p_map.add_argument("--attestation", default="", help="Write PQC-signed ML-DSA-87+Ed25519 attestation JSON")
    p_map.add_argument("--json", default="", help="Write full structured analysis JSON")

    p_ver = sub.add_parser("verify-attestation", help="Verify a PQC-signed architecture attestation bundle")
    p_ver.add_argument("bundle", help="Path to *-pqc-attestation.json")
    p_ver.add_argument("--data-dir", default=base_data, help="Local PQC vault & key directory")

    p_hook = sub.add_parser("install-hook", help="Install a local Git pre-commit hook to keep diagrams fresh")
    p_hook.add_argument("repo_dir", help="Local Git repository directory")
    p_hook.add_argument("--docs-dir", default="docs/architecture", help="Relative directory inside repo for generated docs")
    p_hook.add_argument("--force", action="store_true", help="Overwrite an existing pre-commit hook")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "map":
            return _cmd_map(args)
        if args.command == "verify-attestation":
            return _cmd_verify_attestation(args)
        if args.command == "install-hook":
            return _cmd_install_hook(args)
        return 1
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
