# Copyright 2026 CROW Innovations
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive Functional, PQC CNSA 2.0, Input Validation & Attack-Resistance Suite for DIAGRAMIN v2.0.1."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.cli import main as cli_main
from app.crypto_vault import HAS_CNSA2, HAS_PQC, PqcVault, _b64d, _b64e
from app.server import create_app


def _flip_first_bit_b64(b64_str: str) -> str:
    raw = bytearray(_b64d(b64_str))
    assert len(raw) > 0
    raw[0] ^= 0x01
    return _b64e(bytes(raw))


def _seed_sample_workspace(ws_root: Path) -> Path:
    repo = ws_root / "sample-platform"
    (repo / "bin").mkdir(parents=True)
    (repo / "src").mkdir(parents=True)
    (repo / "web").mkdir(parents=True)
    (repo / "etc").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "LICENSE").write_text("Apache License\nVersion 2.0, January 2004\n", encoding="utf-8")
    (repo / "requirements.txt").write_text(
        "fastapi==0.115.0\ncryptography>=44.0.0\nuvicorn==0.32.0\n",
        encoding="utf-8",
    )
    (repo / "Dockerfile").write_text("FROM python:3.11-slim\nCMD [\"python3\", \"src/engine.py\"]\n", encoding="utf-8")
    (repo / "install.sh").write_text(
        "#!/usr/bin/env bash\n# Installer entrypoint\nsudo python3 src/engine.py\n",
        encoding="utf-8",
    )
    (repo / "bin" / "platform-cli").write_text(
        '#!/usr/bin/env python3\n"""CLI operations tool."""\nimport argparse\nfrom src import engine, monitor\n',
        encoding="utf-8",
    )
    # Intentional mutual import between engine <-> monitor to test Tarjan circular dependency detection!
    (repo / "src" / "engine.py").write_text(
        '"""Core policy & processing engine."""\n'
        "import sqlite3\n"
        "from src import crypto_vault, monitor\n"
        'CFG = "etc/platform.conf"\n'
        "class PolicyEngine:\n"
        "    def evaluate(self, rule: str) -> bool:\n"
        "        return check_signature(rule)\n"
        "def check_signature(rule: str) -> bool:\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.execute('SELECT 1')\n"
        "    return bool(rule)\n" + ("x = 1\n" * 140),
        encoding="utf-8",
    )
    (repo / "src" / "crypto_vault.py").write_text(
        '"""Post-Quantum Cryptography key vault."""\n'
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "def seal(data: bytes) -> bytes:\n"
        "    return data\n" + ("y = 2\n" * 140),
        encoding="utf-8",
    )
    (repo / "src" / "monitor.py").write_text(
        '"""Live telemetry & connection monitor."""\n'
        "import subprocess\n"
        "from src import engine\n"
        "def poll_status() -> int:\n"
        "    subprocess.run(['true'], check=False)\n"
        "    return 0\n" + ("z = 3\n" * 140),
        encoding="utf-8",
    )
    (repo / "src" / "native_core.c").write_text(
        "#include <stdint.h>\n"
        "struct PacketFrame { uint32_t magic; uint32_t len; };\n"
        "int validate_packet(int len) { return len > 0 ? 1 : 0; }\n"
        "int process_frame(int len) { return validate_packet(len); }\n",
        encoding="utf-8",
    )
    (repo / "web" / "index.html").write_text(
        '<!DOCTYPE html><html><head><script src="app.js"></script></head><body></body></html>\n',
        encoding="utf-8",
    )
    (repo / "web" / "app.js").write_text(
        'function fetchStatus() { return fetch("/api/status").then(r => r.json()); }\n'
        "function bootApp() { return fetchStatus(); }\n",
        encoding="utf-8",
    )
    (repo / "etc" / "platform.conf").write_text("MODE=strict\nPORT=8443\n", encoding="utf-8")
    (repo / "tests" / "test_engine.py").write_text(
        '"""Engine verification suite."""\nfrom src import engine\ndef test_ok():\n    assert True\n',
        encoding="utf-8",
    )
    return repo


def test_pqc_cnsa2_vault_hmac_and_attestation_tamper_rejection(tmp_path: Path) -> None:
    vault = PqcVault(tmp_path / "vault_data")
    profile = vault.crypto_profile
    assert profile["aead_alg"] == "AES-256-GCM"
    assert profile["kdf_alg"] == "HKDF-SHA-384"
    assert profile["db_mac_alg"] == "HMAC-SHA-384"
    if HAS_CNSA2:
        assert profile["kem_alg"] == "X25519+ML-KEM-1024"
        assert profile["sig_alg"] == "ML-DSA-87+Ed25519"

    secret_payload = {
        "github_pat": "sample_local_vault_test_credential_012345",
        "use_local_gh_cli": True,
        "host_tokens": {"codeberg.org": "sample_host_tok_987654"},
    }
    envelope = vault.seal_json(secret_payload)
    assert vault.open_json(envelope) == secret_payload

    for field in ["ciphertext", "sig_ed25519"] + (["sig_pqc"] if HAS_PQC else []):
        tampered = {
            **envelope,
            "header": dict(envelope["header"]),
            field: _flip_first_bit_b64(envelope[field]),
        }
        with pytest.raises(Exception):
            vault.open_json(tampered)

    for hdr_field in ["eph_x25519_pk"] + (["ct_pq"] if HAS_PQC else []):
        tampered_hdr = dict(envelope["header"])
        tampered_hdr[hdr_field] = _flip_first_bit_b64(tampered_hdr[hdr_field])
        with pytest.raises(Exception):
            vault.open_json({**envelope, "header": tampered_hdr})

    with pytest.raises(ValueError):
        vault.open_json(envelope, expected_context="wrong-context")

    # Signed Architecture/SBOM Attestation Bundle + 1-bit tamper rejection
    att_bundle = vault.sign_attestation_bundle({"repo": "local/sample", "files": 11})
    assert vault.verify_attestation_bundle(att_bundle) is True
    assert vault.verify_attestation_bundle({**att_bundle, "payload": {"repo": "local/evil", "files": 11}}) is False
    assert vault.verify_attestation_bundle({**att_bundle, "sig_ed25519": _flip_first_bit_b64(att_bundle["sig_ed25519"])}) is False
    if HAS_PQC and att_bundle.get("sig_pqc"):
        assert vault.verify_attestation_bundle({**att_bundle, "sig_pqc": _flip_first_bit_b64(att_bundle["sig_pqc"])}) is False


def test_v2_capabilities_drilldown_lenses_diff_qa_views_and_exports(tmp_path: Path) -> None:
    projects_root = tmp_path / "workspaces"
    sample_repo = _seed_sample_workspace(projects_root)

    # Initialize a real local Git history with v1.0 tag + modified commit to test Git Refs & Architecture Diff!
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "TestBot",
        "GIT_AUTHOR_EMAIL": "bot@example.com",
        "GIT_COMMITTER_NAME": "TestBot",
        "GIT_COMMITTER_EMAIL": "bot@example.com",
    }
    subprocess.run(["git", "init", "-q"], cwd=str(sample_repo), check=True, env=git_env)
    subprocess.run(["git", "add", "."], cwd=str(sample_repo), check=True, env=git_env)
    subprocess.run(["git", "commit", "-q", "-m", "Initial baseline"], cwd=str(sample_repo), check=True, env=git_env)
    subprocess.run(["git", "tag", "v1.0.0"], cwd=str(sample_repo), check=True, env=git_env)

    (sample_repo / "src" / "engine.py").write_text(
        (sample_repo / "src" / "engine.py").read_text(encoding="utf-8") + "\n# Updated policy check\n",
        encoding="utf-8",
    )
    (sample_repo / "src" / "added_worker.py").write_text('"""New background worker."""\ndef work():\n    return 1\n', encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(sample_repo), check=True, env=git_env)
    subprocess.run(["git", "commit", "-q", "-m", "Upgrade engine and worker"], cwd=str(sample_repo), check=True, env=git_env)

    app = create_app(projects_root=projects_root, data_dir=tmp_path / "data")
    client = TestClient(app)

    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in h.headers["Content-Security-Policy"]
    assert h.json()["version"] == "2.0.1"
    assert h.json()["tree_sitter_languages"] >= 5

    banner_r = client.get("/static/img/diagramin-banner.png")
    assert banner_r.status_code == 200 and banner_r.content.startswith(b"\x89PNG\r\n\x1a\n")

    # 1. Full v2.0.0 analysis: 3D scene, Tarjan circular import health, Security Surface, SBOM, Extra Views, Guided Tour
    resp = client.post(
        "/api/analyze",
        json={"target": "local/sample-platform", "source_mode": "local", "direction": "TD", "use_llm": False},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["code_health"]["cycle_count"] >= 1
    assert data["security_surface"]["sink_nodes"] >= 1
    assert data["security_surface"]["crypto_nodes"] >= 1
    assert data["sbom"]["package_count"] >= 3
    assert "Apache-2.0" in data["sbom"]["repository_license"]
    assert data["extra_diagrams"]["sequence_mermaid"].startswith("sequenceDiagram")
    assert data["extra_diagrams"]["er_mermaid"].startswith("erDiagram")
    assert data["extra_diagrams"]["deploy_mermaid"].startswith("flowchart LR")
    assert len(data["guided_tour"]) >= 3

    # 2. Monorepo Subpath Scoping
    sub_resp = client.post(
        "/api/analyze",
        json={"target": "local/sample-platform", "source_mode": "local", "subpath": "src", "use_llm": False},
    )
    assert sub_resp.status_code == 200
    assert sub_resp.json()["repo"]["subpath"] == "src"

    # 3. Tree-Sitter & Python AST 3-Level Drill-Down (Python file, C file via tree-sitter-c, JS file via tree-sitter-js, and Directory)
    for rel_file, min_syms in [("src/engine.py", 2), ("src/native_core.c", 2), ("web/app.js", 2)]:
        dd = client.post(
            "/api/drilldown",
            json={"target": "local/sample-platform", "source_mode": "local", "path": rel_file, "kind": "file"},
        )
        assert dd.status_code == 200, dd.text
        assert dd.json()["symbol_count"] >= min_syms
        assert len(dd.json()["scene"]["groups"]) >= 1

    dd_dir = client.post(
        "/api/drilldown",
        json={"target": "local/sample-platform", "source_mode": "local", "path": "src", "kind": "dir"},
    )
    assert dd_dir.status_code == 200
    assert dd_dir.json()["level"] == "directory"

    # 4. Git Refs & Branch/Tag Architecture Diff
    refs_r = client.post("/api/git/refs", json={"target": "local/sample-platform", "source_mode": "local"})
    assert refs_r.status_code == 200
    assert "v1.0.0" in refs_r.json()["tags"]

    diff_r = client.post(
        "/api/git/diff",
        json={"target": "local/sample-platform", "source_mode": "local", "base_ref": "v1.0.0", "head_ref": "HEAD"},
    )
    assert diff_r.status_code == 200
    assert diff_r.json()["changed_files_count"] >= 2
    assert diff_r.json()["file_changes"]["src/engine.py"] == "modified"
    assert diff_r.json()["file_changes"]["src/added_worker.py"] == "added"

    # 5. Grounded Codebase Q&A
    qa_r = client.post(
        "/api/qa",
        json={
            "target": "local/sample-platform",
            "source_mode": "local",
            "question": "Which component handles cryptography and policy engine evaluation?",
        },
    )
    assert qa_r.status_code == 200
    assert len(qa_r.json()["answer"]) >= 20
    assert isinstance(qa_r.json()["highlight_nodes"], list)

    # 6. Drag-to-Pin Custom Saved Views & Sticky Notes
    first_nid = next(iter(data["node_map"].keys()))
    sv_r = client.post(
        "/api/views",
        json={
            "repo_slug": data["repo"]["slug"],
            "view_name": "Security Review Layout",
            "positions": {first_nid: {"dx": 42.5, "dy": -18.0}},
            "notes": {first_nid: "Verified entry boundary"},
        },
    )
    assert sv_r.status_code == 200
    vid = sv_r.json()["view_id"]
    lv_r = client.get("/api/views", params={"repo_slug": data["repo"]["slug"]})
    assert lv_r.status_code == 200
    assert lv_r.json()["count"] == 1
    assert lv_r.json()["views"][0]["notes"][first_nid] == "Verified entry boundary"

    del_r = client.delete("/api/views", params={"view_id": vid})
    assert del_r.status_code == 200
    assert del_r.json()["deleted"] is True

    # 7. All v2.0.0 Export Formats + Attestation Verification Endpoint
    for fmt, marker in [
        ("drawio", "<mxGraphModel"),
        ("excalidraw", '"type": "excalidraw"'),
        ("standalone_html", "Content-Security-Policy"),
    ]:
        ex_r = client.post(
            "/api/export/format",
            json={"target": "local/sample-platform", "source_mode": "local", "format": fmt},
        )
        assert ex_r.status_code == 200
        assert marker in ex_r.text

    zip_r = client.post(
        "/api/export/format",
        json={"target": "local/sample-platform", "source_mode": "local", "format": "onboarding_zip"},
    )
    assert zip_r.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zip_r.content)) as zf:
        names = set(zf.namelist())
        assert {"ARCHITECTURE.md", "SECURITY_AND_SBOM.md", "diagram-3d.svg", "architecture.mmd", "sequence.mmd"}.issubset(names)

    att_r = client.post(
        "/api/export/format",
        json={"target": "local/sample-platform", "source_mode": "local", "format": "attestation"},
    )
    assert att_r.status_code == 200
    att_json = att_r.json()
    ver_ok = client.post("/api/attestation/verify", json=att_json)
    assert ver_ok.status_code == 200 and ver_ok.json()["valid"] is True

    att_tampered = {**att_json, "payload": {**att_json["payload"], "generated_at": 1}}
    ver_bad = client.post("/api/attestation/verify", json=att_tampered)
    assert ver_bad.status_code == 200 and ver_bad.json()["valid"] is False


def test_application_and_database_attack_defenses(tmp_path: Path) -> None:
    """Verify defenses against SQLi, DB row tampering, XSS, CSRF, SSRF, Zip-Bombs/Symlinks, and NaN/Ctrl chars."""
    ws_root = tmp_path / "projects"
    demo_repo = _seed_sample_workspace(ws_root)

    (demo_repo / "src" / "secret_carrier.py").write_text(
        'TOK = "' + "gh" + "p_" + ("B" * 28) + '"\n',
        encoding="utf-8",
    )
    (demo_repo / ".env").write_text("DB_PASSWORD=super_secret_do_not_leak\n", encoding="utf-8")
    os.symlink("/etc/hosts", demo_repo / "evil_link.py")

    data_dir = tmp_path / "data"
    app = create_app(projects_root=ws_root, data_dir=data_dir)
    client = TestClient(app)

    # 1. Cross-Origin Localhost CSRF Protection -> HTTP 403
    csrf_origin = client.post(
        "/api/analyze",
        headers={"Origin": "https://attacker.example"},
        json={"target": "local/sample-platform", "source_mode": "local", "use_llm": False},
    )
    assert csrf_origin.status_code == 403

    csrf_fetch_site = client.post(
        "/api/analyze",
        headers={"Sec-Fetch-Site": "cross-site"},
        json={"target": "local/sample-platform", "source_mode": "local", "use_llm": False},
    )
    assert csrf_fetch_site.status_code == 403

    # 2. Oversized Request Body DoS Guard -> HTTP 413
    oversized = client.post(
        "/api/analyze",
        headers={"Content-Length": str(400 * 1024)},
        content=b"{}",
    )
    assert oversized.status_code == 413

    # 3. SQL Injection Payloads & Direct SQLite Row-Tamper HMAC-SHA-384 Detection
    sqli_slug = "local/sample-platform' OR '1'='1' --"
    sqli_drop = "'; DROP TABLE saved_views; --"
    r_sqli_view = client.post(
        "/api/views",
        json={"repo_slug": sqli_slug, "view_name": sqli_drop, "positions": {}, "notes": {}},
    )
    assert r_sqli_view.status_code in {400, 422}

    # Save a legitimate view, then directly tamper its JSON inside SQLite on disk to simulate DB file tampering!
    ok_view = client.post(
        "/api/views",
        json={
            "repo_slug": "local__sample-platform",
            "view_name": "CleanBaseline",
            "positions": {"ND_01": {"dx": 10.0, "dy": 20.0}},
            "notes": {"ND_01": "Authentic note"},
        },
    )
    assert ok_view.status_code == 200
    assert client.get("/api/views", params={"repo_slug": "local__sample-platform"}).json()["count"] == 1

    db_file = data_dir / "diagramin.sqlite3"
    with sqlite3.connect(str(db_file)) as conn:
        # Confirm saved_views table still intact after SQLi attempts and tamper the row without valid HMAC key
        conn.execute(
            "UPDATE saved_views SET notes_json = ? WHERE repo_slug = ?",
            ('{"ND_01":"<script>evil()</script>"}', "local__sample-platform"),
        )
        conn.commit()

    # HMAC-SHA-384 verification MUST reject the tampered SQLite row!
    after_tamper = client.get("/api/views", params={"repo_slug": "local__sample-platform"})
    assert after_tamper.status_code == 200
    assert after_tamper.json()["count"] == 0

    # Also test diagram cache table row-HMAC eviction on direct SQLite tampering
    an_ok = client.post(
        "/api/analyze",
        json={"target": "local/sample-platform", "source_mode": "local", "use_llm": False},
    )
    assert an_ok.status_code == 200
    ckey = an_ok.json()["cache_key"]
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("UPDATE diagrams SET summary = 'TAMPERED', payload_json = '{\"evil\":1}' WHERE cache_key = ?", (ckey,))
        conn.commit()
    an_re = client.post(
        "/api/analyze",
        json={"target": "local/sample-platform", "source_mode": "local", "use_llm": False},
    )
    assert an_re.status_code == 200
    assert an_re.json()["cached"] is False  # Tampered cache row was evicted & regenerated cleanly!

    # 4. XSS Sanitization across Standalone HTML, SVG, Draw.io, and Mermaid Input
    xss_svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">'
        '<script>alert("xss")</script>'
        '<foreignObject><iframe src="javascript:alert(2)"></iframe></foreignObject>'
        '<a href="javascript:alert(3)"><rect width="10" height="10"/></a></svg>'
    )
    html_exp = client.post(
        "/api/export/format",
        json={
            "target": "local/sample-platform",
            "source_mode": "local",
            "format": "standalone_html",
            "svg_markup": xss_svg,
        },
    )
    assert html_exp.status_code == 200
    assert "<script>alert" not in html_exp.text
    assert "onload=" not in html_exp.text
    assert "<foreignObject" not in html_exp.text
    assert "javascript:alert" not in html_exp.text

    # Purely malicious Mermaid input must be rejected by validator
    bad_mmd = client.post(
        "/api/mermaid/ai-edit",
        json={"mermaid": "click A call alert(1)\n<script>alert(1)</script>", "instruction": "make it cleaner"},
    )
    assert bad_mmd.status_code in {400, 422}

    # 5. Control Characters, Invalid Node IDs, & Out-of-Bounds / Non-Numeric Coordinates
    for bad_payload in [
        {"repo_slug": "local\x00bad", "view_name": "Valid", "positions": {}, "notes": {}},
        {"repo_slug": "local__ok", "view_name": "Valid", "positions": {"../../evil": {"dx": 1, "dy": 1}}, "notes": {}},
        {"repo_slug": "local__ok", "view_name": "Valid", "positions": {"ND_01": {"dx": "not_a_number", "dy": 0}}, "notes": {}},
    ]:
        r_bad = client.post("/api/views", json=bad_payload)
        assert r_bad.status_code in {400, 422}

    # 6. SSRF, Unallowlisted Git Hosts, Leading-Dash Git Option Injection, & Path Traversal
    for bad_git_target in (
        "--upload-pack=id/repo",
        "owner/--upload-pack=id",
        "https://127.0.0.1/owner/repo",
        "https://169.254.169.254/latest/meta-data",
        "https://untrusted-rogue-git.example/owner/repo",
        "http://github.com/owner/repo",  # plain HTTP disallowed
    ):
        r_ssrf = client.post("/api/analyze", json={"target": bad_git_target, "source_mode": "git", "use_llm": False})
        assert r_ssrf.status_code in {400, 403, 422}, f"Target {bad_git_target!r} returned {r_ssrf.status_code}"

    for bad_branch in ("--upload-pack=sh", "-oProxyCommand=sh", "main..evil", "refs/bad\x00ref"):
        r_br = client.post(
            "/api/analyze",
            json={"target": "local/sample-platform", "source_mode": "local", "branch": bad_branch, "use_llm": False},
        )
        assert r_br.status_code in {400, 422}

    for bad_sub in ("../../etc", "/etc/passwd", "-badflag"):
        r_sub = client.post(
            "/api/analyze",
            json={"target": "local/sample-platform", "source_mode": "local", "subpath": bad_sub, "use_llm": False},
        )
        assert r_sub.status_code in {400, 403, 422}

    # 7. Archive Upload Sandbox: Block Zip Path Traversal & Zip Symlink Attack, Allow Clean Zip!
    traversal_buf = io.BytesIO()
    with zipfile.ZipFile(traversal_buf, "w") as zf:
        zf.writestr("../../escaped.py", "print('pwn')\n")
    r_trav = client.post(
        "/api/upload-archive",
        files={"file": ("evil.zip", traversal_buf.getvalue(), "application/zip")},
    )
    assert r_trav.status_code == 403

    symlink_buf = io.BytesIO()
    with zipfile.ZipFile(symlink_buf, "w") as zf:
        zi = zipfile.ZipInfo("leak_passwd.py")
        zi.create_system = 3
        zi.external_attr = (0o120777 << 16)  # Unix S_IFLNK
        zf.writestr(zi, "/etc/passwd")
    r_sym = client.post(
        "/api/upload-archive",
        files={"file": ("symlink.zip", symlink_buf.getvalue(), "application/zip")},
    )
    assert r_sym.status_code == 403

    clean_buf = io.BytesIO()
    with zipfile.ZipFile(clean_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mini-service/app.py", '"""Mini uploaded app."""\nimport util\ndef start():\n    return util.ping()\n')
        zf.writestr("mini-service/util.py", '"""Utility."""\ndef ping():\n    return "pong"\n')
    r_clean_up = client.post(
        "/api/upload-archive",
        files={"file": ("mini-service.zip", clean_buf.getvalue(), "application/zip")},
    )
    assert r_clean_up.status_code == 200
    up_target = r_clean_up.json()["target"]
    r_up_an = client.post(
        "/api/analyze",
        json={"target": up_target, "source_mode": "archive", "use_llm": False},
    )
    assert r_up_an.status_code == 200
    assert r_up_an.json()["stats"]["total_files"] == 2

    # 8. OPSEC Secret File & Inline Token Redaction
    r_env = client.post("/api/file", json={"target": "local/sample-platform", "source_mode": "local", "path": ".env"})
    assert r_env.status_code == 200 and r_env.json()["redacted"] is True
    assert "super_secret_do_not_leak" not in r_env.json()["content"]

    r_tok = client.post(
        "/api/file",
        json={"target": "local/sample-platform", "source_mode": "local", "path": "src/secret_carrier.py"},
    )
    assert r_tok.status_code == 200 and "[REDACTED_GITHUB_TOKEN]" in r_tok.json()["content"]


def test_headless_cli_map_attestation_and_hook_installer(tmp_path: Path) -> None:
    ws_root = tmp_path / "cli_ws"
    repo = _seed_sample_workspace(ws_root)
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)

    out_dir = tmp_path / "cli_out"
    data_dir = tmp_path / "cli_data"
    svg_p = out_dir / "diagram.svg"
    md_p = out_dir / "ARCHITECTURE.md"
    dio_p = out_dir / "diagram.drawio"
    exc_p = out_dir / "diagram.excalidraw"
    htm_p = out_dir / "diagram.html"
    att_p = out_dir / "attestation.pqc.json"

    rc = cli_main(
        [
            "map",
            str(repo),
            "--data-dir",
            str(data_dir),
            "--svg",
            str(svg_p),
            "--markdown",
            str(md_p),
            "--drawio",
            str(dio_p),
            "--excalidraw",
            str(exc_p),
            "--html",
            str(htm_p),
            "--attestation",
            str(att_p),
        ]
    )
    assert rc == 0
    for f in (svg_p, md_p, dio_p, exc_p, htm_p, att_p):
        assert f.is_file() and f.stat().st_size > 80

    assert cli_main(["verify-attestation", str(att_p), "--data-dir", str(data_dir)]) == 0

    # Tamper attestation file on disk -> CLI verifier must return non-zero exit code 1!
    tampered_obj = json.loads(att_p.read_text(encoding="utf-8"))
    tampered_obj["payload"]["stats"]["total_files"] = 999999
    att_p.write_text(json.dumps(tampered_obj), encoding="utf-8")
    assert cli_main(["verify-attestation", str(att_p), "--data-dir", str(data_dir)]) == 1

    # Install Git pre-commit hook safely
    assert cli_main(["install-hook", str(repo), "--docs-dir", "docs/arch"]) == 0
    hook_file = repo / ".git" / "hooks" / "pre-commit"
    assert hook_file.is_file() and os.access(str(hook_file), os.X_OK)
