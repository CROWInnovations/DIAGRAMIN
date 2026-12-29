# Copyright 2026 CROW Innovations
# SPDX-License-Identifier: Apache-2.0
"""Self-Contained Positive & Abuse/Security Verification Suite for DIAGRAMIN v1.0.0."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.crypto_vault import HAS_PQC, PqcVault, _b64d, _b64e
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

    (repo / "install.sh").write_text(
        "#!/usr/bin/env bash\n# Installer entrypoint\nsudo python3 src/engine.py\n",
        encoding="utf-8",
    )
    (repo / "bin" / "platform-cli").write_text(
        '#!/usr/bin/env python3\n"""CLI operations tool."""\nimport argparse\nfrom src import engine, monitor\n',
        encoding="utf-8",
    )
    (repo / "src" / "engine.py").write_text(
        '"""Core policy & processing engine."""\nfrom src import crypto_vault\nCFG = "etc/platform.conf"\n' + ("x = 1\n" * 160),
        encoding="utf-8",
    )
    (repo / "src" / "crypto_vault.py").write_text(
        '"""Post-Quantum Cryptography key vault."""\ndef seal(data: bytes) -> bytes:\n    return data\n' + ("y = 2\n" * 160),
        encoding="utf-8",
    )
    (repo / "src" / "monitor.py").write_text(
        '"""Live telemetry & connection monitor."""\nfrom src import engine\n' + ("z = 3\n" * 160),
        encoding="utf-8",
    )
    (repo / "web" / "index.html").write_text(
        '<!DOCTYPE html><html><head><script src="app.js"></script></head><body></body></html>\n',
        encoding="utf-8",
    )
    (repo / "web" / "app.js").write_text(
        'fetch("/api/status").then(r => r.json());\n',
        encoding="utf-8",
    )
    (repo / "etc" / "platform.conf").write_text("MODE=strict\nPORT=8443\n", encoding="utf-8")
    (repo / "tests" / "test_engine.py").write_text(
        '"""Engine verification suite."""\nfrom src import engine\ndef test_ok():\n    assert True\n',
        encoding="utf-8",
    )
    return repo


def test_pqc_vault_roundtrip_and_tamper_rejection(tmp_path: Path) -> None:
    vault = PqcVault(tmp_path / "vault_data")
    profile = vault.crypto_profile
    assert profile["aead_alg"] == "AES-256-GCM"
    assert profile["kdf_alg"] == "HKDF-SHA-384"

    secret_payload = {"github_pat": "sample_local_vault_test_credential_012345", "use_local_gh_cli": True}
    envelope = vault.seal_json(secret_payload)
    opened = vault.open_json(envelope)
    assert opened == secret_payload

    tamper_fields = ["ciphertext", "sig_ed25519"] + (["sig_mldsa65"] if HAS_PQC else [])
    for field in tamper_fields:
        tampered = {
            **envelope,
            "header": dict(envelope["header"]),
            field: _flip_first_bit_b64(envelope[field]),
        }
        with pytest.raises(Exception):
            vault.open_json(tampered)

    hdr_fields = ["eph_x25519_pk"] + (["ct_pq"] if HAS_PQC else [])
    for hdr_field in hdr_fields:
        tampered_hdr = dict(envelope["header"])
        tampered_hdr[hdr_field] = _flip_first_bit_b64(tampered_hdr[hdr_field])
        tampered_env = {**envelope, "header": tampered_hdr}
        with pytest.raises(Exception):
            vault.open_json(tampered_env)

    with pytest.raises(ValueError):
        vault.open_json(envelope, expected_context="wrong-context")


def test_3d_scene_diagram_and_markdown_export(tmp_path: Path) -> None:
    projects_root = tmp_path / "workspaces"
    sample_repo = _seed_sample_workspace(projects_root)

    app = create_app(projects_root=projects_root, data_dir=tmp_path / "data")
    client = TestClient(app)

    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.headers["X-Frame-Options"] == "SAMEORIGIN"
    assert "default-src 'self'" in h.headers["Content-Security-Policy"]

    resp = client.post(
        "/api/analyze",
        json={
            "target": "local/sample-platform",
            "source_mode": "local",
            "direction": "TD",
            "use_llm": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["repo"]["source"] == "local"
    assert data["mermaid"].startswith("flowchart TD")
    assert len(data["node_map"]) >= 5
    assert len(data["scene"]["actors"]) >= 1
    assert len(data["scene"]["groups"]) >= 3

    sample_real = sample_repo.resolve()
    for nid, info in data["node_map"].items():
        assert nid.startswith("ND_")
        target_path = (sample_real / info["path"]).resolve()
        assert target_path.exists(), f"Node {nid} points to non-existent path {info['path']}"
        assert sample_real in target_path.parents or target_path == sample_real

    first_node = next(iter(data["node_map"].values()))
    f_resp = client.post(
        "/api/file",
        json={"target": "local/sample-platform", "source_mode": "local", "path": first_node["path"]},
    )
    assert f_resp.status_code == 200
    assert f_resp.json()["kind"] in {"file", "dir"}

    md_resp = client.get("/local/sample-platform.md")
    assert md_resp.status_code == 200
    assert "```mermaid" in md_resp.text

    home_resp = client.get("/")
    assert home_resp.status_code == 200
    assert "inputHomeOmnibar" in home_resp.text

    bad_ai = client.post("/api/mermaid/ai-edit", json={"mermaid": "flowchart TD\nA-->B", "instruction": " "})
    assert bad_ai.status_code in {400, 422}


def test_security_abuse_vectors_and_opsec_shield(tmp_path: Path) -> None:
    ws_root = tmp_path / "projects"
    demo_repo = ws_root / "DemoApp"
    demo_repo.mkdir(parents=True)

    (demo_repo / "main.py").write_text(
        '"""Main service."""\nimport helper\nTOK = "' + "gh" + "p_" + ("A" * 28) + '"\n',
        encoding="utf-8",
    )
    (demo_repo / "helper.py").write_text('"""Helper module."""\ndef run():\n    return 42\n', encoding="utf-8")
    (demo_repo / ".env").write_text("DB_PASSWORD=super_secret_do_not_leak\n", encoding="utf-8")
    (demo_repo / "server.key").write_text(
        "-----BEGIN TEST KEY-----\nPlaceholder\n-----END TEST KEY-----\n",
        encoding="utf-8",
    )
    os.symlink("/etc/hosts", demo_repo / "evil_link.py")

    app = create_app(projects_root=ws_root, data_dir=tmp_path / "data")
    client = TestClient(app)

    for bad_path in ("../../etc/passwd", "../outside", ".git/config", "evil_link.py"):
        r = client.post(
            "/api/file",
            json={"target": "local/DemoApp", "source_mode": "local", "path": bad_path},
        )
        assert r.status_code in {400, 403, 404}

    for malicious_target in (
        "--upload-pack=id/repo",
        "owner/--upload-pack=id",
        "-oProxyCommand=sh/repo",
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data",
        "../../etc/shadow",
    ):
        r = client.post(
            "/api/analyze",
            json={"target": malicious_target, "source_mode": "github"},
        )
        assert r.status_code == 400, f"Expected 400 for {malicious_target!r}, got {r.status_code}"

    for sec_file in (".env", "server.key"):
        r = client.post(
            "/api/file",
            json={"target": "local/DemoApp", "source_mode": "local", "path": sec_file},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["redacted"] is True
        assert "super_secret_do_not_leak" not in body["content"]

    r_main = client.post(
        "/api/file",
        json={"target": "local/DemoApp", "source_mode": "local", "path": "main.py"},
    )
    assert r_main.status_code == 200
    assert "[REDACTED_GITHUB_TOKEN]" in r_main.json()["content"]
