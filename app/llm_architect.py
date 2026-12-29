# Copyright 2026 CROW Innovations
# SPDX-License-Identifier: Apache-2.0
"""Local OpenAI-Compatible LLM Architect & Local Mermaid Live Co-Pilot.

100% Private Local Execution:
- Connects ONLY to `127.0.0.1` loopback LLM servers (`Ollama` :11434, `llama.cpp`
  :11435/:8080, `LM Studio` :1234, or `vLLM` :8000, configurable via `DIAGRAMIN_LLM_URL`).
- Auto-discovers the active loaded model via `/v1/models` (or `DIAGRAMIN_LLM_MODEL`).
- Uses `reasoning_budget: 0` + `chat_template_kwargs: {"enable_thinking": False}`
  for fast structured JSON & Mermaid generation.
- Grounds every 3D card strictly in verified repository `ND_XX` IDs so file clicks
  are 100% real and hallucination-free.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import httpx

from .analyzer import _sanitize_mermaid_label

CANDIDATE_LOOPBACK_URLS = (
    "http://127.0.0.1:11434",
    "http://127.0.0.1:11435",
    "http://127.0.0.1:1234",
    "http://127.0.0.1:8000",
)

THINK_TAG_RE = re.compile(r"<think>[\s\S]*?</think>", re.IGNORECASE)
JSON_BLOCK_RE = re.compile(r"\{[\s\S]*\}")
CODE_FENCE_RE = re.compile(r"^```(?:mermaid)?\s*|\s*```$", re.IGNORECASE | re.MULTILINE)
UNSAFE_MERMAID_LINE_RE = re.compile(r"^\s*(?:click\s+|%%\{)", re.IGNORECASE)

PALETTE_SEQUENCE = ["rose", "sand", "periwinkle", "mint", "lilac", "aqua"]


def gpu_lease_remaining_sec() -> float:
    """Return remaining seconds on an optional external GPU priority lease file (0 if free)."""
    lease_env = os.environ.get("DIAGRAMIN_GPU_LEASE_FILE", "").strip()
    if not lease_env:
        return 0.0
    lease_path = Path(lease_env)
    if not lease_path.is_file():
        return 0.0
    try:
        data = json.loads(lease_path.read_text(encoding="utf-8"))
        exp = float(data.get("expires_at", 0.0) or 0.0)
        if bool(data.get("active", True)) and exp > time.time():
            return exp - time.time()
    except Exception:
        pass
    return 0.0


class LocalLlmArchitect:
    """Grounded local LLM 3D architecture designer & Mermaid Live Editor AI co-pilot."""

    def __init__(self, base_url: str = "", model: str = "") -> None:
        configured_url = (base_url or os.environ.get("DIAGRAMIN_LLM_URL", "")).strip().rstrip("/")
        if configured_url and not configured_url.startswith(("http://127.0.0.1:", "https://127.0.0.1:")):
            raise ValueError("LocalLlmArchitect must bind strictly to 127.0.0.1 loopback")
        self._explicit_url = configured_url
        self._explicit_model = (model or os.environ.get("DIAGRAMIN_LLM_MODEL", "")).strip()
        self._cached_endpoint: tuple[float, str, str] | None = None

    async def _resolve_endpoint(self) -> tuple[str, str, bool]:
        """Discover active loopback LLM endpoint and loaded model ID."""
        now = time.time()
        if self._cached_endpoint and (now - self._cached_endpoint[0] < 30.0):
            return (self._cached_endpoint[1], self._cached_endpoint[2], True)

        urls = [self._explicit_url] if self._explicit_url else list(CANDIDATE_LOOPBACK_URLS)
        async with httpx.AsyncClient(timeout=1.8, follow_redirects=False) as client:
            for candidate in urls:
                try:
                    resp = await client.get(f"{candidate}/v1/models")
                    if resp.status_code == 200:
                        payload = resp.json()
                        models = [
                            str(m.get("id", ""))
                            for m in (payload.get("data") or [])
                            if isinstance(m, dict) and m.get("id")
                        ]
                        chosen_model = self._explicit_model or (models[0] if models else "local-llm")
                        self._cached_endpoint = (now, candidate, chosen_model)
                        return (candidate, chosen_model, True)
                except Exception:
                    continue

        fallback_url = self._explicit_url or CANDIDATE_LOOPBACK_URLS[0]
        fallback_model = self._explicit_model or "local-llm"
        return (fallback_url, fallback_model, False)

    async def probe_health(self) -> dict[str, Any]:
        rem = gpu_lease_remaining_sec()
        endpoint, model_id, online = await self._resolve_endpoint()
        return {
            "online": online,
            "endpoint": endpoint,
            "model": model_id,
            "gpu_lease_busy": rem > 0.0,
        }

    async def _wait_for_gpu_lease(self, max_wait_sec: float = 6.0) -> bool:
        rem = gpu_lease_remaining_sec()
        if rem <= 0.0:
            return True
        if rem <= max_wait_sec:
            await asyncio.sleep(min(rem + 0.15, max_wait_sec))
            return gpu_lease_remaining_sec() <= 0.0
        return False

    async def enrich_or_modify(
        self,
        base_analysis: dict[str, Any],
        display_name: str,
        direction: str = "TD",
        custom_prompt: str = "",
        timeout_sec: float = 45.0,
    ) -> dict[str, Any]:
        """Generate the complete 3D domain architecture, actors, titles, verbs & summary via local LLM."""
        endpoint, model_id, online = await self._resolve_endpoint()
        can_use_gpu = online and await self._wait_for_gpu_lease(max_wait_sec=6.0)
        if not can_use_gpu:
            if custom_prompt.strip():
                return self._deterministic_prompt_filter(
                    base_analysis,
                    direction=direction,
                    custom_prompt=custom_prompt,
                    status_note="Local LLM offline/busy — applied instant deterministic focus filter.",
                )
            return {
                **base_analysis,
                "llm_meta": {
                    "used": False,
                    "mode": "deterministic_ast",
                    "note": "Rendered instant multi-language AST graph (0 GPU).",
                },
            }

        node_map: dict[str, dict[str, Any]] = base_analysis["node_map"]
        edges: list[dict[str, Any]] = base_analysis["edges"]
        compact_nodes = [
            {
                "id": nid,
                "path": info["path"],
                "default_title": info["title"],
                "layer": info["layer"],
                "lines": info["lines"],
            }
            for nid, info in node_map.items()
        ]
        compact_edges = [
            f"{e['source']} -> {e['target']} ({e['label']})" for e in edges[:24]
        ]

        focus_clause = (
            f"USER CUSTOM FOCUS: {custom_prompt.strip()[:400]}\n"
            "Select the 6 to 14 verified node IDs that best satisfy this focus, organize them into "
            "3 to 4 uppercase architectural domain groups tailored specifically to this repository's purpose, "
            "define 1 to 2 top user/caller actors, and label key action flows (2-3 lowercase words)."
            if custom_prompt.strip()
            else (
                "Analyze this repository's real purpose and organize its verified components into 3 or 4 "
                "clean uppercase architectural domain groups tailored specifically to this codebase "
                "(e.g. Row 1: CLI / FRONTEND / ENTRYPOINTS, Row 2: CORE ENGINE / COMPILER / API / FIRMWARE, "
                "Row 3 Left: DATA / MODELS / CONFIGS, Row 3 Right: SERVICES / DRIVERS / UI / TESTS). "
                "Define 2 realistic top actors (e.g. Developer, End User, Browser Client, Hardware Device, Administrator), "
                "give each component a crisp 2-3 word Title-Case name, refine 8-12 directed edges with 2-word "
                "lowercase action verbs (mark secondary/control flows dashed=true), and write a clear 2-sentence plain-English summary."
            )
        )

        system_msg = (
            "You are DIAGRAMIN Local AI Architect running 100% offline on localhost. "
            "NEVER invent node IDs or file paths; ONLY use ND_XX IDs from VERIFIED NODES. "
            "Keep output compact (2 actors, 3-4 groups, at most 12 key edges, 2-sentence summary). "
            "Return ONLY valid JSON matching:\n"
            "{\n"
            '  "summary": "2-sentence plain-English overview of how the repo works",\n'
            '  "actors": [{"label": "Developer", "target": "ND_01", "verb": "runs commands"}],\n'
            '  "titles": {"ND_01": "Command Parser"},\n'
            '  "groups": [\n'
            '    {"title": "INTERFACE", "nodes": ["ND_01", "ND_02"]},\n'
            '    {"title": "CORE ENGINE", "nodes": ["ND_03", "ND_04"]},\n'
            '    {"title": "CONFIGURATION", "nodes": ["ND_05", "ND_06"]},\n'
            '    {"title": "VERIFICATION", "nodes": ["ND_07", "ND_08"]}\n'
            "  ],\n"
            '  "edges": [{"source": "ND_01", "target": "ND_03", "label": "dispatches call", "dashed": false}]\n'
            "}"
        )
        user_msg = (
            f"Repository: {display_name}\n"
            f"{focus_clause}\n\n"
            f"VERIFIED NODES:\n{json.dumps(compact_nodes, ensure_ascii=False)}\n\n"
            f"DETECTED CODE FLOWS:\n" + "\n".join(compact_edges)
        )

        t0 = time.monotonic()
        try:
            async with httpx.AsyncClient(timeout=timeout_sec, follow_redirects=False) as client:
                resp = await client.post(
                    f"{endpoint}/v1/chat/completions",
                    json={
                        "model": model_id,
                        "messages": [
                            {"role": "system", "content": system_msg},
                            {"role": "user", "content": user_msg},
                        ],
                        "temperature": 0.15,
                        "max_tokens": 1600,
                        "response_format": {"type": "json_object"},
                        "chat_template_kwargs": {"enable_thinking": False},
                        "reasoning_budget": 0,
                    },
                )
                resp.raise_for_status()
                raw_content = (
                    resp.json()["choices"][0]["message"].get("content", "") or ""
                )
        except Exception as exc:
            if custom_prompt.strip():
                return self._deterministic_prompt_filter(
                    base_analysis,
                    direction=direction,
                    custom_prompt=custom_prompt,
                    status_note=f"Local LLM unavailable ({type(exc).__name__}) — applied deterministic focus.",
                )
            return {
                **base_analysis,
                "llm_meta": {
                    "used": False,
                    "mode": "deterministic_fallback",
                    "note": f"Rendered deterministic AST graph ({type(exc).__name__}).",
                },
            }

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        cleaned = THINK_TAG_RE.sub("", raw_content).strip()
        m = JSON_BLOCK_RE.search(cleaned)
        if not m:
            return {
                **base_analysis,
                "llm_meta": {"used": False, "mode": "deterministic_fallback", "latency_ms": elapsed_ms},
            }
        try:
            parsed = json.loads(m.group(0))
        except Exception:
            return {
                **base_analysis,
                "llm_meta": {"used": False, "mode": "deterministic_fallback", "latency_ms": elapsed_ms},
            }

        return self._compile_grounded_llm_result(
            base_analysis=base_analysis,
            parsed=parsed,
            direction=direction,
            custom_prompt=custom_prompt,
            elapsed_ms=elapsed_ms,
            model_id=model_id,
        )

    async def rewrite_mermaid(
        self,
        current_mermaid: str,
        instruction: str,
        repo_name: str = "",
        timeout_sec: float = 25.0,
    ) -> dict[str, Any]:
        """Local LLM AI Co-Pilot for the Split-Pane Local Mermaid Live Editor."""
        clean_inst = (instruction or "").strip()
        if not clean_inst:
            raise ValueError("Instruction cannot be empty")

        endpoint, model_id, online = await self._resolve_endpoint()
        if not online or not await self._wait_for_gpu_lease(max_wait_sec=6.0):
            raise RuntimeError("No active local LLM detected on 127.0.0.1 (start Ollama or llama-server).")

        system_msg = (
            "You are DIAGRAMIN's Local Mermaid Live Editor AI running 100% offline on localhost. "
            "Modify the user's Mermaid flowchart according to their instruction. "
            "Rules:\n"
            "1. Output ONLY raw valid Mermaid code starting with `flowchart TD` or `flowchart LR` (no markdown ``` fences, no prose).\n"
            "2. Wrap all node labels in double quotes inside brackets, e.g. ND_01[\"Title<br/>file.py\"].\n"
            "3. Never emit `click` directives or HTML `<script>` tags."
        )
        user_msg = (
            f"Repository: {repo_name or 'Repository'}\n"
            f"Instruction: {clean_inst[:500]}\n\n"
            f"Current Mermaid:\n{current_mermaid[:18000]}"
        )

        t0 = time.monotonic()
        async with httpx.AsyncClient(timeout=timeout_sec, follow_redirects=False) as client:
            resp = await client.post(
                f"{endpoint}/v1/chat/completions",
                json={
                    "model": model_id,
                    "messages": [
                        {"role": "system", "content": system_msg},
                        {"role": "user", "content": user_msg},
                    ],
                    "temperature": 0.15,
                    "max_tokens": 1100,
                    "chat_template_kwargs": {"enable_thinking": False},
                    "reasoning_budget": 0,
                },
            )
            resp.raise_for_status()
            raw = resp.json()["choices"][0]["message"].get("content", "") or ""

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        cleaned = THINK_TAG_RE.sub("", raw).strip()
        cleaned = CODE_FENCE_RE.sub("", cleaned).strip()

        safe_lines = [
            ln
            for ln in cleaned.splitlines()
            if not UNSAFE_MERMAID_LINE_RE.match(ln) and "javascript:" not in ln.lower()
        ]
        result_mermaid = "\n".join(safe_lines).strip()
        if not result_mermaid.startswith(("flowchart ", "graph ", "sequenceDiagram", "stateDiagram", "classDiagram", "erDiagram")):
            raise RuntimeError("Local LLM returned invalid Mermaid header; keeping current editor buffer.")

        return {
            "mermaid": result_mermaid,
            "model": model_id,
            "latency_ms": elapsed_ms,
        }

    def _compile_grounded_llm_result(
        self,
        base_analysis: dict[str, Any],
        parsed: dict[str, Any],
        direction: str,
        custom_prompt: str,
        elapsed_ms: int,
        model_id: str = "local-llm",
    ) -> dict[str, Any]:
        direction = "LR" if str(direction).upper() == "LR" else "TD"
        orig_map: dict[str, dict[str, Any]] = base_analysis["node_map"]
        valid_ids = set(orig_map.keys())
        base_scene = base_analysis.get("scene") or {}

        base_cards_by_id: dict[str, dict[str, Any]] = {}
        for nid, info in orig_map.items():
            base_cards_by_id[nid] = {
                "id": nid,
                "title": info["title"],
                "display_path": info["subtitle"],
                "subtitle": info.get("role_hint", info["subtitle"]),
                "path": info["path"],
                "kind": info["kind"],
                "layer": info["layer"],
                "lines": info["lines"],
                "file_count": info["file_count"],
            }

        raw_groups = parsed.get("groups") if isinstance(parsed.get("groups"), list) else []
        keep_ids: list[str] = []
        placed_in_groups: set[str] = set()
        llm_built_groups: list[dict[str, Any]] = []

        titles_override = parsed.get("titles") if isinstance(parsed.get("titles"), dict) else {}
        if not titles_override and isinstance(parsed.get("subtitles"), dict):
            titles_override = parsed["subtitles"]

        for g_idx, grp in enumerate(raw_groups[:5]):
            if not isinstance(grp, dict) or not isinstance(grp.get("nodes"), list):
                continue
            g_nids = [
                nid
                for nid in grp["nodes"]
                if isinstance(nid, str) and nid in valid_ids and nid not in placed_in_groups
            ][:4]
            if not g_nids:
                continue
            placed_in_groups.update(g_nids)
            keep_ids.extend(g_nids)

            tier = 1 if g_idx == 0 else (2 if g_idx == 1 else 3)
            palette = PALETTE_SEQUENCE[g_idx % len(PALETTE_SEQUENCE)]
            g_title = _sanitize_mermaid_label(str(grp.get("title") or f"DOMAIN {g_idx + 1}")).upper()[:24]
            llm_built_groups.append(
                {
                    "id": f"GRP_LLM_{g_idx + 1}",
                    "title": g_title,
                    "palette": palette,
                    "tier": tier,
                    "slot": "center" if tier < 3 else ("left" if g_idx == 2 else "right"),
                    "node_ids": g_nids,
                }
            )

        if len(keep_ids) < 4:
            keep_ids = list(orig_map.keys())
            llm_built_groups = []

        keep_set = set(keep_ids)
        new_node_map: dict[str, dict[str, Any]] = {}
        for nid in keep_ids:
            entry = dict(orig_map[nid])
            cand_title = titles_override.get(nid)
            if isinstance(cand_title, str) and 3 <= len(cand_title.strip()) <= 30:
                clean_t = _sanitize_mermaid_label(cand_title.strip())[:26]
                entry["title"] = clean_t
                if nid in base_cards_by_id:
                    base_cards_by_id[nid]["title"] = clean_t
            new_node_map[nid] = entry

        final_groups: list[dict[str, Any]] = []
        if llm_built_groups:
            for lg in llm_built_groups:
                cards = [base_cards_by_id[nid] for nid in lg["node_ids"] if nid in base_cards_by_id]
                if cards:
                    final_groups.append(
                        {
                            "id": lg["id"],
                            "title": lg["title"],
                            "palette": lg["palette"],
                            "tier": lg["tier"],
                            "slot": lg["slot"],
                            "cards": cards,
                        }
                    )
        else:
            for grp in base_scene.get("groups", []):
                cards = [base_cards_by_id[c["id"]] for c in grp.get("cards", []) if c["id"] in keep_set]
                if cards:
                    final_groups.append({**grp, "cards": cards})

        rendered_ids = [c["id"] for g in final_groups for c in g["cards"]]
        keep_set = set(rendered_ids)
        new_node_map = {nid: new_node_map[nid] for nid in rendered_ids if nid in new_node_map}

        final_actors: list[dict[str, str]] = []
        final_actor_edges: list[dict[str, Any]] = []
        raw_actors = parsed.get("actors") if isinstance(parsed.get("actors"), list) else []
        for a_idx, act in enumerate(raw_actors[:3], start=1):
            if not isinstance(act, dict):
                continue
            lbl = _sanitize_mermaid_label(str(act.get("label") or "")).strip()[:18]
            tgt = str(act.get("target") or "")
            if tgt not in keep_set:
                tgt = rendered_ids[min(a_idx - 1, len(rendered_ids) - 1)] if rendered_ids else ""
            verb = _sanitize_mermaid_label(str(act.get("verb") or "invokes")).lower()[:20]
            if lbl and tgt in keep_set:
                aid = f"ACT_LLM_{a_idx}"
                final_actors.append({"id": aid, "label": lbl})
                final_actor_edges.append(
                    {"source": aid, "target": tgt, "label": verb, "dashed": False}
                )

        if not final_actors:
            final_actor_edges = [
                ae for ae in base_scene.get("actor_edges", []) if ae.get("target") in keep_set
            ]
            act_ids = {ae["source"] for ae in final_actor_edges}
            final_actors = [a for a in base_scene.get("actors", []) if a["id"] in act_ids]

        final_edges: list[dict[str, Any]] = []
        seen_pairs: set[tuple[str, str]] = set()
        out_deg: defaultdict[str, int] = defaultdict(int)

        raw_llm_edges = parsed.get("edges") if isinstance(parsed.get("edges"), list) else []
        for item in raw_llm_edges[:22]:
            if not isinstance(item, dict):
                continue
            s = str(item.get("source", ""))
            t = str(item.get("target", ""))
            if (
                s in keep_set
                and t in keep_set
                and s != t
                and (s, t) not in seen_pairs
                and (t, s) not in seen_pairs
                and out_deg[s] < 4
            ):
                seen_pairs.add((s, t))
                out_deg[s] += 1
                lbl = _sanitize_mermaid_label(str(item.get("label") or "calls")).lower()[:22]
                final_edges.append(
                    {
                        "source": s,
                        "target": t,
                        "label": lbl,
                        "dashed": bool(item.get("dashed", False)),
                        "weight": 3,
                    }
                )

        for e in base_analysis["edges"]:
            s, t = e["source"], e["target"]
            if (
                s in keep_set
                and t in keep_set
                and (s, t) not in seen_pairs
                and (t, s) not in seen_pairs
                and out_deg[s] < 4
                and len(final_edges) < 18
            ):
                seen_pairs.add((s, t))
                out_deg[s] += 1
                final_edges.append(dict(e))

        m_lines: list[str] = [f"flowchart {direction}"]
        for act in final_actors:
            m_lines.append(f'    {act["id"]}(("{_sanitize_mermaid_label(act["label"])}")):::actorSphere')

        palette_to_class = {
            "rose": "layerEntry",
            "sand": "layerSec",
            "periwinkle": "layerData",
            "mint": "layerMon",
            "lilac": "layerUi",
            "aqua": "layerOps",
        }
        for grp in final_groups:
            cls = palette_to_class.get(grp["palette"], "layerCore")
            m_lines.append(f'    subgraph {grp["id"]}["{_sanitize_mermaid_label(grp["title"])}"]')
            for c in grp["cards"]:
                t1 = _sanitize_mermaid_label(c["title"])
                t2 = _sanitize_mermaid_label(c.get("display_path") or c["path"])
                m_lines.append(f'        {c["id"]}["{t1}<br/>{t2}"]:::{cls}')
            m_lines.append("    end")

        for ae in final_actor_edges:
            m_lines.append(f'    {ae["source"]} -->|"{_sanitize_mermaid_label(ae["label"])}"| {ae["target"]}')

        for e in final_edges:
            arrow = "-.->" if e.get("dashed") else "-->"
            lbl = _sanitize_mermaid_label(str(e.get("label", "")))[:22]
            if lbl:
                m_lines.append(f'    {e["source"]} {arrow}|"{lbl}"| {e["target"]}')
            else:
                m_lines.append(f'    {e["source"]} {arrow} {e["target"]}')

        m_lines.extend(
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

        inc: dict[str, list[dict[str, str]]] = defaultdict(list)
        out: dict[str, list[dict[str, str]]] = defaultdict(list)
        for e in final_edges:
            s, t, lbl = e["source"], e["target"], e.get("label", "")
            out[s].append(
                {"id": t, "title": new_node_map[t]["title"], "path": new_node_map[t]["path"], "label": lbl}
            )
            inc[t].append(
                {"id": s, "title": new_node_map[s]["title"], "path": new_node_map[s]["path"], "label": lbl}
            )
        for nid, info in new_node_map.items():
            info["incoming"] = inc.get(nid, [])
            info["outgoing"] = out.get(nid, [])

        llm_summary = str(parsed.get("summary") or "").strip()
        summary = llm_summary if len(llm_summary) >= 24 else base_analysis["summary"]

        stats = dict(base_analysis["stats"])
        stats["diagram_nodes"] = len(new_node_map)
        stats["diagram_edges"] = len(final_edges) + len(final_actor_edges)

        updated_scene = {
            "actors": final_actors,
            "actor_edges": final_actor_edges,
            "groups": final_groups,
            "edges": final_edges,
        }

        tour_steps: list[dict[str, str]] = []
        for grp in final_groups:
            for card in grp.get("cards", [])[:2]:
                cid = card["id"]
                info = new_node_map.get(cid, {})
                outs = ", ".join(o["title"] for o in info.get("outgoing", [])[:3])
                tour_steps.append(
                    {
                        "node_id": cid,
                        "title": f"{grp['title']} · {card['title']}",
                        "path": card.get("path", ""),
                        "caption": f"In {grp['title']} ({card.get('path', '')}). "
                        + (f"Flows into {outs}." if outs else "Executes domain logic."),
                    }
                )
                if len(tour_steps) >= 7:
                    break
            if len(tour_steps) >= 7:
                break

        return {
            **base_analysis,
            "stats": stats,
            "summary": summary,
            "scene": updated_scene,
            "guided_tour": tour_steps or base_analysis.get("guided_tour", []),
            "mermaid": "\n".join(m_lines),
            "direction": direction,
            "node_map": new_node_map,
            "edges": final_edges,
            "llm_meta": {
                "used": True,
                "mode": "local_openai_compat",
                "model": "Local AI",
                "latency_ms": elapsed_ms,
                "custom_prompt": custom_prompt.strip(),
            },
        }

    def _deterministic_prompt_filter(
        self,
        base_analysis: dict[str, Any],
        direction: str,
        custom_prompt: str,
        status_note: str,
    ) -> dict[str, Any]:
        keywords = [
            w.lower()
            for w in re.findall(r"[A-Za-z0-9_-]{3,}", custom_prompt)
            if w.lower() not in {"the", "and", "for", "with", "show", "focus", "only", "diagram", "flow", "how"}
        ]
        orig_map: dict[str, dict[str, Any]] = base_analysis["node_map"]
        matched: set[str] = set()
        for nid, info in orig_map.items():
            hay = f"{info['title']} {info['subtitle']} {info['path']} {info['layer']}".lower()
            if any(k in hay for k in keywords):
                matched.add(nid)

        if matched:
            neighbors = set(matched)
            for e in base_analysis["edges"]:
                if e["source"] in matched or e["target"] in matched:
                    neighbors.add(e["source"])
                    neighbors.add(e["target"])
            selected = [nid for nid in orig_map if nid in neighbors][:14]
        else:
            selected = list(orig_map.keys())

        base_scene = base_analysis.get("scene") or {}
        groups_filtered = []
        for g in base_scene.get("groups", []):
            ns = [c["id"] for c in g.get("cards", []) if c["id"] in selected]
            if ns:
                groups_filtered.append({"title": g["title"], "nodes": ns})

        return self._compile_grounded_llm_result(
            base_analysis=base_analysis,
            parsed={
                "summary": f"{base_analysis['summary']} (Focused on: {custom_prompt.strip()[:120]})",
                "groups": groups_filtered,
            },
            direction=direction,
            custom_prompt=custom_prompt,
            elapsed_ms=0,
        ) | {
            "llm_meta": {
                "used": False,
                "mode": "deterministic_focus_filter",
                "note": status_note,
                "custom_prompt": custom_prompt.strip(),
            }
        }

    async def answer_repo_question(
        self,
        question: str,
        repo_name: str,
        node_map: dict[str, dict[str, Any]],
        snippets: list[dict[str, str]],
        timeout_sec: float = 28.0,
    ) -> dict[str, Any]:
        """Answer a codebase question grounded strictly in OPSEC-filtered component snippets."""
        clean_q = (question or "").strip()[:500]
        if not clean_q:
            raise ValueError("Question cannot be empty")

        q_words = [
            w.lower()
            for w in re.findall(r"[A-Za-z0-9_]{3,}", clean_q)
            if w.lower() not in {"how", "where", "what", "does", "the", "this", "work", "are", "for", "and"}
        ]
        scored_ids: list[tuple[int, str]] = []
        for nid, info in node_map.items():
            hay = f"{info.get('title', '')} {info.get('path', '')} {info.get('layer_title', '')}".lower()
            hits = sum(2 for w in q_words if w in hay)
            scored_ids.append((hits, nid))
        scored_ids.sort(key=lambda x: (-x[0], x[1]))
        fallback_ids = [nid for sc, nid in scored_ids if sc > 0][:4] or list(node_map.keys())[:3]

        endpoint, model_id, online = await self._resolve_endpoint()
        if online and await self._wait_for_gpu_lease(max_wait_sec=5.0):
            sys_msg = (
                "You are DIAGRAMIN's Local Codebase Q&A Assistant running 100% offline. "
                "Answer the user's question concisely in 2-4 plain-English sentences using ONLY the provided "
                "verified components and code snippets. Never invent filenames or node IDs. "
                "Return ONLY valid JSON: {\"answer\": \"...\", \"highlight_nodes\": [\"ND_01\"]}"
            )
            comp_list = [
                {"id": nid, "title": v.get("title"), "path": v.get("path"), "layer": v.get("layer_title")}
                for nid, v in node_map.items()
            ]
            usr_msg = (
                f"Repository: {repo_name}\nQuestion: {clean_q}\n\n"
                f"Components:\n{json.dumps(comp_list)}\n\n"
                f"Code Excerpts:\n{json.dumps(snippets[:6])}"
            )
            try:
                async with httpx.AsyncClient(timeout=timeout_sec, follow_redirects=False) as client:
                    resp = await client.post(
                        f"{endpoint}/v1/chat/completions",
                        json={
                            "model": model_id,
                            "messages": [
                                {"role": "system", "content": sys_msg},
                                {"role": "user", "content": usr_msg},
                            ],
                            "temperature": 0.15,
                            "max_tokens": 550,
                            "response_format": {"type": "json_object"},
                            "chat_template_kwargs": {"enable_thinking": False},
                            "reasoning_budget": 0,
                        },
                    )
                    resp.raise_for_status()
                    raw = resp.json()["choices"][0]["message"].get("content", "") or ""
                    cleaned = THINK_TAG_RE.sub("", raw).strip()
                    m = JSON_BLOCK_RE.search(cleaned)
                    if m:
                        parsed = json.loads(m.group(0))
                        ans = str(parsed.get("answer") or "").strip()
                        h_nodes = [
                            nid
                            for nid in (parsed.get("highlight_nodes") or [])
                            if isinstance(nid, str) and nid in node_map
                        ] or fallback_ids
                        if ans:
                            return {
                                "answer": ans,
                                "highlight_nodes": h_nodes[:5],
                                "citations": [
                                    {"id": nid, "title": node_map[nid]["title"], "path": node_map[nid]["path"]}
                                    for nid in h_nodes[:5]
                                ],
                                "used_llm": True,
                            }
            except Exception:
                pass

        cited = [
            {"id": nid, "title": node_map[nid]["title"], "path": node_map[nid]["path"]}
            for nid in fallback_ids
            if nid in node_map
        ]
        summary_list = ", ".join(f"{c['title']} ({c['path']})" for c in cited)
        return {
            "answer": f"Matched key components in {repo_name}: {summary_list}. Click any highlighted card to inspect its implementation.",
            "highlight_nodes": [c["id"] for c in cited],
            "citations": cited,
            "used_llm": False,
        }
