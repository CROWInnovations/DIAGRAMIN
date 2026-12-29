/* DIAGRAMIN Frontend Controller v1.0.0 — 100% Local AI + 3D Studio + Local Mermaid Live Editor */
(function () {
  "use strict";

  const state = {
    currentAnalysis: null,
    originalMermaid: "",
    renderMode: "3d", // "3d" | "mermaid"
    selectedNodeId: null,
    inspectorCode: "",
    zoom: 1.0,
    panX: 0,
    panY: 0,
    isPanning: false,
    panStartX: 0,
    panStartY: 0,
    renderSeq: 0,
    livePreviewTimer: null
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const t = $("toastBanner");
    if (!t) return;
    t.textContent = msg;
    t.classList.remove("hidden");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => t.classList.add("hidden"), 2800);
  }

  function closeAllPopovers() {
    ["popRepoSwitcher", "popInfo", "popExport", "popRegen"].forEach((id) => {
      $(id)?.classList.add("hidden");
    });
  }

  function togglePopover(id) {
    const el = $(id);
    if (!el) return;
    const wasHidden = el.classList.contains("hidden");
    closeAllPopovers();
    if (wasHidden) el.classList.remove("hidden");
  }

  function initialTargetFromUrl() {
    const path = (window.location.pathname || "/").replace(/^\/+|\/+$/g, "");
    if (!path || path.startsWith("api/") || path.startsWith("static/")) {
      return "";
    }
    const parts = path.split("/");
    if (parts.length >= 2) {
      return `${parts[0]}/${parts[1].replace(/\.md$/i, "")}`;
    }
    if (parts.length === 1) {
      return `local/${parts[0].replace(/\.md$/i, "")}`;
    }
    return "";
  }

  function initLocalMermaid() {
    if (!window.mermaid) return;
    window.mermaid.initialize({
      startOnLoad: false,
      securityLevel: "strict",
      theme: "base",
      flowchart: { htmlLabels: true, curve: "basis", nodeSpacing: 34, rankSpacing: 44 }
    });
  }

  function applyTransform() {
    const layer = $("diagramCanvas");
    if (!layer) return;
    layer.style.transform = `translate(${Math.round(state.panX)}px, ${Math.round(state.panY)}px) scale(${state.zoom.toFixed(3)})`;
    $("zoomPctLabel").textContent = `${Math.round(state.zoom * 100)}%`;
  }

  function fitDiagramToViewport() {
    const vp = $("diagramViewport");
    const svg = $("diagramCanvas")?.querySelector("svg");
    if (!vp || !svg) return;
    const vpRect = vp.getBoundingClientRect();

    let svgW = 1060;
    let svgH = 720;
    const vb = svg.viewBox && svg.viewBox.baseVal;
    if (vb && vb.width > 0 && vb.height > 0) {
      svgW = vb.width;
      svgH = vb.height;
    }

    const inspectorOpen = !$("inspectorPane").classList.contains("hidden");
    const rightReserve = inspectorOpen ? Math.min(475, vpRect.width * 0.43) : 24;
    const availW = Math.max(280, vpRect.width - rightReserve - 36);
    const availH = Math.max(240, vpRect.height - 52);

    const scale = Math.min(1.08, Math.max(0.35, Math.min(availW / svgW, availH / svgH)));
    state.zoom = scale;
    state.panX = Math.max(16, (vpRect.width - rightReserve - svgW * scale) / 2 + 10);
    state.panY = Math.max(18, (vpRect.height - svgH * scale) / 2 + 8);
    $("btnZoomFit").classList.add("active-fit");
    applyTransform();
  }

  function setExactZoom(targetZoom) {
    const vp = $("diagramViewport");
    if (!vp) return;
    const rect = vp.getBoundingClientRect();
    const cx = rect.width / 2;
    const cy = rect.height / 2;
    const clamped = Math.min(2.6, Math.max(0.25, targetZoom));
    state.panX = cx - ((cx - state.panX) / state.zoom) * clamped;
    state.panY = cy - ((cy - state.panY) / state.zoom) * clamped;
    state.zoom = clamped;
    $("btnZoomFit").classList.remove("active-fit");
    applyTransform();
  }

  async function renderActiveDiagram() {
    const container = $("diagramCanvas");
    if (!container || !state.currentAnalysis) return;
    container.innerHTML = "";

    if (state.renderMode === "3d" && state.currentAnalysis.scene && window.Diagram3DRenderer) {
      const svg = window.Diagram3DRenderer.render3DArchitectureSvg(state.currentAnalysis.scene, {
        onNodeClick: (nid) => selectNode(nid)
      });
      container.appendChild(svg);
      syncSelectedHighlight();
      requestAnimationFrame(() => fitDiagramToViewport());
      return;
    }

    // Raw Mermaid view on main canvas
    initLocalMermaid();
    state.renderSeq += 1;
    try {
      const { svg } = await window.mermaid.render(`mmd_main_${state.renderSeq}`, state.currentAnalysis.mermaid);
      container.innerHTML = svg;
      container.querySelectorAll("g.node").forEach((g) => {
        const m = (g.getAttribute("id") || "").match(/\b(ND_\d+)\b/);
        if (!m) return;
        const nid = m[1];
        g.classList.add("clickable-node");
        g.setAttribute("data-node-id", nid);
        g.style.cursor = "pointer";
        g.addEventListener("click", (ev) => {
          ev.stopPropagation();
          selectNode(nid);
        });
      });
      syncSelectedHighlight();
      requestAnimationFrame(() => fitDiagramToViewport());
    } catch (err) {
      const pre = document.createElement("pre");
      pre.className = "insp-pre";
      pre.style.padding = "24px";
      pre.textContent = `Mermaid syntax error:\n${String(err)}`;
      container.appendChild(pre);
    }
  }

  /* Split-Pane Local Mermaid Live Studio Real-Time Previewer */
  async function updateMermaidLivePreview() {
    const src = ($("textareaMermaidSource").value || "").trim();
    const lineCount = src ? src.split("\n").length : 0;
    $("lblMmdLines").textContent = `${lineCount} lines`;

    const box = $("mermaidLivePreviewBox");
    const status = $("lblMmdStatus");
    if (!src || !window.mermaid) {
      box.innerHTML = "";
      return;
    }
    initLocalMermaid();
    state.renderSeq += 1;
    try {
      const { svg } = await window.mermaid.render(`mmd_live_${state.renderSeq}`, src);
      box.innerHTML = svg;
      const svgEl = box.querySelector("svg");
      if (svgEl) {
        svgEl.style.maxWidth = "100%";
        svgEl.style.maxHeight = "100%";
        svgEl.style.height = "auto";
      }
      status.className = "mmd-status-ok";
      status.textContent = "● VALID MERMAID";
    } catch (err) {
      status.className = "mmd-status-err";
      const firstLine = String(err).split("\n")[0].slice(0, 72);
      status.textContent = `✕ ${firstLine}`;
    }
  }

  function openMermaidLiveStudio() {
    const src = state.currentAnalysis?.mermaid || "";
    $("textareaMermaidSource").value = src;
    $("mermaidModal").classList.remove("hidden");
    updateMermaidLivePreview();
  }

  async function runMermaidAiRewrite() {
    const prompt = ($("inputMermaidAiPrompt").value || "").trim();
    const currentSrc = $("textareaMermaidSource").value || "";
    if (!prompt) {
      showToast("Enter an edit instruction for Local AI");
      return;
    }
    const btn = $("btnRunMermaidAi");
    btn.disabled = true;
    btn.textContent = "✦ Thinking...";
    try {
      const resp = await fetch("/api/mermaid/ai-edit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mermaid: currentSrc,
          instruction: prompt,
          repo_name: state.currentAnalysis?.repo?.display_name || ""
        })
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data.detail || "Local AI Mermaid edit failed");
        return;
      }
      $("textareaMermaidSource").value = data.mermaid;
      await updateMermaidLivePreview();
      showToast(`Local AI updated Mermaid (${(data.latency_ms / 1000).toFixed(1)}s)`);
    } catch (err) {
      showToast(`AI Rewrite error: ${String(err)}`);
    } finally {
      btn.disabled = false;
      btn.textContent = "✦ AI Rewrite";
    }
  }

  function syncSelectedHighlight() {
    const svg = $("diagramCanvas")?.querySelector("svg");
    if (!svg) return;
    svg.querySelectorAll("g.clickable-node").forEach((g) => {
      g.classList.toggle("active-selected-node", g.getAttribute("data-node-id") === state.selectedNodeId);
    });
  }

  async function selectNode(nid) {
    const info = state.currentAnalysis?.node_map?.[nid];
    if (!info) return;
    state.selectedNodeId = nid;
    syncSelectedHighlight();
    await inspectRepoPath(info.path, info);
  }

  async function inspectRepoPath(relPath, nodeInfo) {
    if (!state.currentAnalysis) return;
    const repo = state.currentAnalysis.repo;
    const target = repo.source === "local" ? `local/${repo.slug.replace(/^local__/, "")}` : repo.display_name;
    try {
      const resp = await fetch("/api/file", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          source_mode: repo.source,
          branch: repo.branch || "",
          path: relPath
        })
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data.detail || "Unable to open path");
        return;
      }
      openInspector(data, nodeInfo);
    } catch (err) {
      showToast(`Failed reading file: ${String(err)}`);
    }
  }

  function openInspector(fileData, nodeInfo) {
    const pane = $("inspectorPane");
    const wasHidden = pane.classList.contains("hidden");
    pane.classList.remove("hidden");
    if (wasHidden) {
      requestAnimationFrame(() => fitDiagramToViewport());
    }

    $("inspectorPath").textContent = nodeInfo ? `${nodeInfo.title} · ${fileData.path}` : (fileData.path || "/");
    const ghLink = $("linkGithubFile");
    if (fileData.github_url) {
      ghLink.href = fileData.github_url;
      ghLink.style.display = "inline-flex";
    } else {
      ghLink.style.display = "none";
    }

    const depsBox = $("inspectorConnections");
    depsBox.innerHTML = "";
    if (nodeInfo && ((nodeInfo.incoming && nodeInfo.incoming.length) || (nodeInfo.outgoing && nodeInfo.outgoing.length))) {
      depsBox.style.display = "block";
      const renderGroup = (title, list, arrow) => {
        if (!list || !list.length) return;
        const wrap = document.createElement("div");
        wrap.style.marginBottom = "5px";
        const h = document.createElement("div");
        h.style.fontSize = "10.5px";
        h.style.fontWeight = "700";
        h.style.color = "#746890";
        h.textContent = title;
        wrap.appendChild(h);
        list.forEach((it) => {
          const btn = document.createElement("button");
          btn.className = "dep-chip";
          btn.textContent = `${arrow} ${it.title}${it.label ? " · " + it.label : ""}`;
          btn.addEventListener("click", () => selectNode(it.id));
          wrap.appendChild(btn);
        });
        depsBox.appendChild(wrap);
      };
      renderGroup("INCOMING FLOWS", nodeInfo.incoming, "←");
      renderGroup("OUTGOING FLOWS", nodeInfo.outgoing, "→");
    } else {
      depsBox.style.display = "none";
    }

    const pre = $("inspectorCodePre");
    if (fileData.kind === "dir") {
      $("inspectorMeta").textContent = `Directory · ${(fileData.entries || []).length} items (click any file to view)`;
      pre.textContent = "";
      state.inspectorCode = (fileData.entries || []).map((e) => e.path).join("\n");
      const list = document.createElement("div");
      (fileData.entries || []).forEach((ent) => {
        const btn = document.createElement("button");
        btn.className = "menu-item";
        btn.style.fontFamily = "var(--font-mono)";
        btn.style.fontSize = "12px";
        const left = document.createElement("span");
        left.textContent = ent.kind === "dir" ? `▸ ${ent.name}/` : ent.name;
        const right = document.createElement("span");
        right.className = "menu-sub";
        right.textContent = ent.redacted ? "SHIELDED" : ent.kind === "dir" ? "DIR" : `${ent.size_bytes.toLocaleString()} B`;
        btn.append(left, right);
        btn.addEventListener("click", () => inspectRepoPath(ent.path, null));
        list.appendChild(btn);
      });
      pre.appendChild(list);
    } else {
      $("inspectorMeta").textContent = `${fileData.redacted ? "OPSEC Shielded" : "Source File"} · ${(fileData.line_count || 0).toLocaleString()} lines · ${(fileData.size_bytes || 0).toLocaleString()} B`;
      state.inspectorCode = fileData.content || "";
      pre.textContent = (fileData.content || "")
        .split("\n")
        .map((ln, idx) => `${String(idx + 1).padStart(4, " ")} │ ${ln}`)
        .join("\n");
    }
  }

  async function runAnalyze(opts) {
    const options = opts || {};
    const target = ($("inputRepoTarget").value || "").trim();
    if (!target) return;

    // Default to full Local AI generation unless explicitly overridden (`useLlm: false`)
    const useLlm = options.useLlm !== undefined ? Boolean(options.useLlm) : true;
    closeAllPopovers();
    $("badgePrivacyStatus").textContent = useLlm ? "GENERATING · LOCAL AI..." : "SCANNING LOCAL AST...";

    try {
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          source_mode: $("selectSourceMode").value,
          direction: "TD",
          use_llm: useLlm,
          custom_prompt: ($("inputCustomPrompt").value || "").trim(),
          force_refresh: Boolean(options.forceRefresh)
        })
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data.detail || "Repository scan failed");
        $("badgePrivacyStatus").textContent = "100% LOCAL · PRIVATE AI";
        return;
      }

      state.currentAnalysis = data;
      state.originalMermaid = data.mermaid || "";
      state.selectedNodeId = null;
      $("inspectorPane").classList.add("hidden");
      $("homeOverlay").classList.add("hidden");
      $("btnCloseHomeOverlay").classList.remove("hidden");
      $("inputRepoTarget").value = data.repo.display_name;
      $("inputHomeOmnibar").value = data.repo.github_url || data.repo.display_name;

      $("lblOwner").textContent = data.repo.owner;
      $("lblRepo").textContent = data.repo.repo;
      $("infoRepoTitle").textContent = `${data.repo.display_name}${data.repo.branch ? " · " + data.repo.branch : ""}`;
      $("infoStatsBadge").textContent = `${data.stats.total_files.toLocaleString()} files · ${data.stats.total_lines.toLocaleString()} LOC`;
      $("infoSummaryText").textContent = data.summary;

      const llmMeta = data.llm_meta || {};
      if (llmMeta.used) {
        const secs = llmMeta.latency_ms ? `${(llmMeta.latency_ms / 1000).toFixed(1)}s` : "cached";
        $("infoLlmBadge").textContent = `✦ Generated by Local AI (127.0.0.1 · ${data.cached ? "Cached" : secs})`;
        $("badgePrivacyStatus").textContent = "100% LOCAL · PRIVATE AI";
      } else {
        $("infoLlmBadge").textContent = `⚡ Local AST Engine (${llmMeta.note || "0 GPU"})`;
        $("badgePrivacyStatus").textContent = "100% LOCAL · AST + PQC";
      }

      const langBox = $("infoLangChips");
      langBox.innerHTML = "";
      (data.stats.languages || []).slice(0, 5).forEach((l) => {
        const chip = document.createElement("span");
        chip.className = "lang-chip";
        chip.textContent = `${l.language} ${l.share_pct}%`;
        langBox.appendChild(chip);
      });

      const urlSlug =
        data.repo.source === "local" && data.repo.owner === "local"
          ? `/local/${data.repo.repo}`
          : `/${data.repo.owner}/${data.repo.repo}`;
      if (window.location.pathname !== urlSlug) {
        window.history.pushState({ target: data.repo.display_name }, "", urlSlug);
      }

      await renderActiveDiagram();
      if (options.toast) showToast(options.toast);
    } catch (err) {
      $("badgePrivacyStatus").textContent = "100% LOCAL · PRIVATE AI";
      showToast(`Analysis error: ${String(err)}`);
    }
  }

  /* Export Suite: 3D SVG, 2x Retina PNG, .mmd, and .md */
  function serializeExportSvg(svgElement) {
    const orig = svgElement || $("diagramCanvas")?.querySelector("svg");
    if (!orig) return null;
    const clone = orig.cloneNode(true);
    const vb = orig.viewBox && orig.viewBox.baseVal;
    const w = Math.ceil((vb && vb.width) || orig.getBoundingClientRect().width || 1100);
    const h = Math.ceil((vb && vb.height) || orig.getBoundingClientRect().height || 760);
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    clone.setAttribute("width", String(w));
    clone.setAttribute("height", String(h));

    const isMidnight = document.documentElement.getAttribute("data-canvas-theme") === "midnight";
    const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    bg.setAttribute("x", vb ? String(vb.x) : "0");
    bg.setAttribute("y", vb ? String(vb.y) : "0");
    bg.setAttribute("width", String(w));
    bg.setAttribute("height", String(h));
    bg.setAttribute("rx", "20");
    bg.setAttribute("fill", isMidnight ? "#1A172D" : "#F6F1FD");
    clone.insertBefore(bg, clone.firstChild);

    return { xml: new XMLSerializer().serializeToString(clone), width: w, height: h };
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }

  function exportSvg(customSvgEl) {
    closeAllPopovers();
    const s = serializeExportSvg(customSvgEl);
    if (!s) return;
    const name = (state.currentAnalysis?.repo?.repo || "diagram").toLowerCase();
    downloadBlob(new Blob([s.xml], { type: "image/svg+xml;charset=utf-8" }), `${name}-architecture.svg`);
    showToast("Downloaded vector SVG");
  }

  function exportPng() {
    closeAllPopovers();
    const s = serializeExportSvg();
    if (!s) return;
    const scale = 2;
    const canvas = document.createElement("canvas");
    canvas.width = s.width * scale;
    canvas.height = s.height * scale;
    const ctx = canvas.getContext("2d");
    const img = new Image();
    img.onload = () => {
      ctx.scale(scale, scale);
      ctx.drawImage(img, 0, 0);
      canvas.toBlob((blob) => {
        if (!blob) return;
        const name = (state.currentAnalysis?.repo?.repo || "diagram").toLowerCase();
        downloadBlob(blob, `${name}-gitdiagram-3d.png`);
        showToast("Downloaded 2x Retina 3D PNG");
      }, "image/png");
    };
    img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(s.xml);
  }

  function makeRepoChip(label, targetValue, badgeText, sourceMode) {
    const chip = document.createElement("button");
    chip.className = "repo-pick-chip";
    chip.textContent = label;
    if (badgeText) {
      const b = document.createElement("span");
      b.style.fontSize = "10px";
      b.style.color = "#7C6F9B";
      b.textContent = badgeText;
      chip.appendChild(b);
    }
    chip.addEventListener("click", () => {
      $("inputRepoTarget").value = targetValue;
      $("inputHomeOmnibar").value = targetValue;
      if (sourceMode) $("selectSourceMode").value = sourceMode;
      runAnalyze({ useLlm: true, forceRefresh: false });
    });
    return chip;
  }

  async function loadLocalWorkspacesAndHealth() {
    // Populate external public GitHub examples immediately
    const pubBox = $("homePublicExamples");
    if (pubBox) {
      pubBox.innerHTML = "";
      ["Bottlepy/bottle", "keleshev/schema", "pallets/click", "fastapi/typer"].forEach((slug) => {
        pubBox.appendChild(makeRepoChip(slug, `https://github.com/${slug}`, "GitHub", "github"));
      });
    }

    try {
      const [pResp, ghReposResp, gResp] = await Promise.all([
        fetch("/api/projects/local"),
        fetch("/api/projects/github"),
        fetch("/api/settings/github")
      ]);
      if (gResp.ok) {
        const g = await gResp.json();
        $("chkUseGhCli").checked = Boolean(g.use_local_gh_cli);
        $("lblGhUser").textContent = g.gh_cli_user || (g.gh_cli_authenticated ? "authenticated" : "not signed in");
        $("lblPatStatus").textContent = g.has_saved_pat
          ? `PQC-sealed PAT active: ${g.masked_pat}`
          : "Using local gh CLI credentials (zero cloud token sharing).";
      }

      const switcherList = $("localRepoList");
      if (switcherList) switcherList.innerHTML = "";

      if (ghReposResp.ok) {
        const ghData = await ghReposResp.json();
        const ghChipBox = $("homeGithubChips");
        const ghSection = $("homeGithubSection");
        if (ghChipBox) ghChipBox.innerHTML = "";
        if (!ghData.repos || ghData.repos.length === 0) {
          if (ghSection) ghSection.classList.add("hidden");
        } else {
          if (ghSection) ghSection.classList.remove("hidden");
        }
        (ghData.repos || []).forEach((r) => {
          if (ghChipBox) {
            ghChipBox.appendChild(
              makeRepoChip(r.full_name, r.full_name, r.private ? "Private" : "Public", "auto")
            );
          }
          if (switcherList) {
            const item = document.createElement("button");
            item.className = "menu-item";
            const left = document.createElement("span");
            left.textContent = r.full_name;
            const right = document.createElement("span");
            right.className = "menu-sub";
            right.textContent = r.private ? "GitHub · Private" : "GitHub · Public";
            item.append(left, right);
            item.addEventListener("click", () => {
              $("inputRepoTarget").value = r.full_name;
              $("selectSourceMode").value = "auto";
              runAnalyze({ useLlm: true, forceRefresh: false });
            });
            switcherList.appendChild(item);
          }
        });
      }

      if (pResp.ok) {
        const pData = await pResp.json();
        const localChipBox = $("homeLocalChips");
        if (localChipBox) localChipBox.innerHTML = "";
        (pData.projects || []).forEach((proj) => {
          const targetSlug = proj.owner !== "local" ? proj.display_name : `local/${proj.name}`;
          if (localChipBox) {
            localChipBox.appendChild(makeRepoChip(proj.name, targetSlug, "Local", "local"));
          }
          if (switcherList) {
            const item = document.createElement("button");
            item.className = "menu-item";
            const left = document.createElement("span");
            left.textContent = `local/${proj.name}`;
            const right = document.createElement("span");
            right.className = "menu-sub";
            right.textContent = "Local Disk";
            item.append(left, right);
            item.addEventListener("click", () => {
              $("inputRepoTarget").value = `local/${proj.name}`;
              $("selectSourceMode").value = "local";
              runAnalyze({ useLlm: true, forceRefresh: false });
            });
            switcherList.appendChild(item);
          }
        });
      }
    } catch (_) {}
  }

  function bindUi() {
    // Home Launcher & Omnibar Bindings
    $("btnHomeLauncher").addEventListener("click", () => {
      closeAllPopovers();
      $("homeOverlay").classList.remove("hidden");
      if (state.currentAnalysis) $("btnCloseHomeOverlay").classList.remove("hidden");
      $("inputHomeOmnibar").focus();
      $("inputHomeOmnibar").select();
    });
    $("btnCloseHomeOverlay").addEventListener("click", () => {
      $("homeOverlay").classList.add("hidden");
    });
    const launchFromHomeOmnibar = () => {
      const val = ($("inputHomeOmnibar").value || "").trim();
      if (!val) {
        showToast("Paste any GitHub URL (https://github.com/owner/repo) or owner/repo");
        return;
      }
      $("inputRepoTarget").value = val;
      $("selectSourceMode").value = val.toLowerCase().startsWith("local/") ? "local" : "auto";
      runAnalyze({ useLlm: true, forceRefresh: false });
    };
    $("btnHomeGenerate").addEventListener("click", launchFromHomeOmnibar);
    $("inputHomeOmnibar").addEventListener("keydown", (e) => {
      if (e.key === "Enter") launchFromHomeOmnibar();
    });

    // Header Popover Triggers
    $("btnRepoSwitcher").addEventListener("click", (e) => {
      e.stopPropagation();
      togglePopover("popRepoSwitcher");
    });
    $("btnInfoMenu").addEventListener("click", (e) => {
      e.stopPropagation();
      togglePopover("popInfo");
    });
    $("btnExportMenu").addEventListener("click", (e) => {
      e.stopPropagation();
      togglePopover("popExport");
    });
    $("btnRegenMenu").addEventListener("click", (e) => {
      e.stopPropagation();
      togglePopover("popRegen");
    });

    ["popRepoSwitcher", "popInfo", "popExport", "popRegen"].forEach((id) => {
      $(id).addEventListener("click", (e) => e.stopPropagation());
    });
    document.addEventListener("click", () => closeAllPopovers());

    // Repo Open (uses Local AI by default)
    $("btnGoRepo").addEventListener("click", () => runAnalyze({ useLlm: true, forceRefresh: false }));
    $("inputRepoTarget").addEventListener("keydown", (e) => {
      if (e.key === "Enter") runAnalyze({ useLlm: true, forceRefresh: false });
    });

    // Focus AI Bar
    $("btnToggleFocus").addEventListener("click", () => {
      const bar = $("focusBar");
      bar.classList.toggle("hidden");
      if (!bar.classList.contains("hidden")) $("inputCustomPrompt").focus();
    });
    $("btnRunFocus").addEventListener("click", () => {
      state.renderMode = "3d";
      runAnalyze({ useLlm: true, forceRefresh: true, toast: "Local AI focused 3D diagram" });
    });
    $("inputCustomPrompt").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        state.renderMode = "3d";
        runAnalyze({ useLlm: true, forceRefresh: true, toast: "Local AI focused 3D diagram" });
      }
    });
    $("btnResetFocus").addEventListener("click", () => {
      $("inputCustomPrompt").value = "";
      $("focusBar").classList.add("hidden");
      runAnalyze({ useLlm: true, forceRefresh: false });
    });

    // Export Actions
    $("actExportPng").addEventListener("click", exportPng);
    $("actExportSvg").addEventListener("click", () => exportSvg(null));
    $("actDownloadMmd").addEventListener("click", () => {
      closeAllPopovers();
      const src = state.currentAnalysis?.mermaid || "";
      if (!src) return;
      const name = (state.currentAnalysis?.repo?.repo || "diagram").toLowerCase();
      downloadBlob(new Blob([src], { type: "text/plain;charset=utf-8" }), `${name}.mmd`);
      showToast("Downloaded .mmd Mermaid file");
    });
    $("actCopyMermaid").addEventListener("click", async () => {
      closeAllPopovers();
      if (!state.currentAnalysis?.mermaid) return;
      await navigator.clipboard.writeText(state.currentAnalysis.mermaid);
      showToast("Copied Mermaid (.mmd) to clipboard");
    });
    $("actOpenMarkdown").addEventListener("click", () => {
      closeAllPopovers();
      const r = state.currentAnalysis?.repo;
      if (!r) return;
      const url = r.source === "local" && r.owner === "local" ? `/local/${r.repo}.md` : `/${r.owner}/${r.repo}.md`;
      window.open(url, "_blank", "noopener");
    });

    // Regenerate Actions
    $("actRegenAi").addEventListener("click", () => {
      state.renderMode = "3d";
      runAnalyze({ useLlm: true, forceRefresh: true, toast: "Regenerated with Local AI" });
    });
    $("actRegenFast").addEventListener("click", () => {
      state.renderMode = "3d";
      runAnalyze({ useLlm: false, forceRefresh: true, toast: "Regenerated via instant AST scan" });
    });
    $("actToggleRenderer").addEventListener("click", async () => {
      closeAllPopovers();
      state.renderMode = state.renderMode === "3d" ? "mermaid" : "3d";
      $("lblRendererToggle").textContent =
        state.renderMode === "3d" ? "Switch to Raw Mermaid View" : "Switch to 3D Tactile View";
      await renderActiveDiagram();
    });

    // 100% Local Split-Pane Mermaid Live Studio Bindings
    $("btnEditMermaid").addEventListener("click", openMermaidLiveStudio);
    $("btnCloseMermaidModal").addEventListener("click", () => $("mermaidModal").classList.add("hidden"));
    $("textareaMermaidSource").addEventListener("input", () => {
      clearTimeout(state.livePreviewTimer);
      state.livePreviewTimer = setTimeout(updateMermaidLivePreview, 180);
    });
    $("btnRunMermaidAi").addEventListener("click", runMermaidAiRewrite);
    $("inputMermaidAiPrompt").addEventListener("keydown", (e) => {
      if (e.key === "Enter") runMermaidAiRewrite();
    });
    $("btnResetMermaidSource").addEventListener("click", () => {
      $("textareaMermaidSource").value = state.originalMermaid;
      updateMermaidLivePreview();
    });
    $("btnMmdExportSvg").addEventListener("click", () => {
      const previewSvg = $("mermaidLivePreviewBox")?.querySelector("svg");
      if (previewSvg) exportSvg(previewSvg);
    });
    $("btnCopyModalMermaid").addEventListener("click", async () => {
      await navigator.clipboard.writeText($("textareaMermaidSource").value || "");
      showToast("Copied Mermaid source");
    });
    $("btnRenderCustomMermaid").addEventListener("click", async () => {
      if (state.currentAnalysis) {
        state.currentAnalysis.mermaid = $("textareaMermaidSource").value;
      }
      state.renderMode = "mermaid";
      $("lblRendererToggle").textContent = "Switch to 3D Tactile View";
      $("mermaidModal").classList.add("hidden");
      await renderActiveDiagram();
      showToast("Applied custom Mermaid to main canvas");
    });
    $("btnBackTo3D").addEventListener("click", async () => {
      state.renderMode = "3d";
      $("lblRendererToggle").textContent = "Switch to Raw Mermaid View";
      $("mermaidModal").classList.add("hidden");
      await renderActiveDiagram();
    });

    // PQC GitHub PAT & Backdrop Theme inside Info Popover
    $("btnSavePat").addEventListener("click", async () => {
      const pat = ($("inputGithubPat").value || "").trim();
      const resp = await fetch("/api/settings/github", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          use_local_gh_cli: $("chkUseGhCli").checked,
          github_pat: pat || null,
          clear_pat: false
        })
      });
      if (resp.ok) {
        $("inputGithubPat").value = "";
        await loadLocalWorkspacesAndHealth();
        showToast("Sealed GitHub settings in PQC ML-KEM-768 vault");
      }
    });
    $("chkUseGhCli").addEventListener("change", async () => {
      await fetch("/api/settings/github", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          use_local_gh_cli: $("chkUseGhCli").checked,
          clear_pat: false
        })
      });
    });

    $("btnThemeLavender").addEventListener("click", () => {
      document.documentElement.setAttribute("data-canvas-theme", "lavender");
      localStorage.setItem("diagramin_canvas_theme", "lavender");
    });
    $("btnThemeMidnight").addEventListener("click", () => {
      document.documentElement.setAttribute("data-canvas-theme", "midnight");
      localStorage.setItem("diagramin_canvas_theme", "midnight");
    });

    // Zoom & Fullscreen HUD Controls
    $("btnZoomIn").addEventListener("click", () => setExactZoom(state.zoom * 1.16));
    $("btnZoomOut").addEventListener("click", () => setExactZoom(state.zoom / 1.16));
    $("btnZoomFit").addEventListener("click", fitDiagramToViewport);
    $("btnZoom100").addEventListener("click", () => setExactZoom(1.0));
    $("btnFullscreen").addEventListener("click", () => {
      const stage = $("stageOuter");
      if (!document.fullscreenElement) {
        stage.requestFullscreen?.();
      } else {
        document.exitFullscreen?.();
      }
    });
    window.addEventListener("resize", () => requestAnimationFrame(fitDiagramToViewport));

    // Wheel Zoom & Drag-to-Pan
    const vp = $("diagramViewport");
    vp.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        const factor = e.deltaY < 0 ? 1.09 : 0.92;
        const next = Math.min(2.8, Math.max(0.25, state.zoom * factor));
        const rect = vp.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const my = e.clientY - rect.top;
        state.panX = mx - ((mx - state.panX) / state.zoom) * next;
        state.panY = my - ((my - state.panY) / state.zoom) * next;
        state.zoom = next;
        $("btnZoomFit").classList.remove("active-fit");
        applyTransform();
      },
      { passive: false }
    );
    vp.addEventListener("mousedown", (e) => {
      if (e.button !== 0 || e.target.closest("g.clickable-node")) return;
      state.isPanning = true;
      state.panStartX = e.clientX - state.panX;
      state.panStartY = e.clientY - state.panY;
      vp.classList.add("panning");
    });
    window.addEventListener("mousemove", (e) => {
      if (!state.isPanning) return;
      state.panX = e.clientX - state.panStartX;
      state.panY = e.clientY - state.panStartY;
      applyTransform();
    });
    window.addEventListener("mouseup", () => {
      if (state.isPanning) {
        state.isPanning = false;
        vp.classList.remove("panning");
      }
    });

    // Inspector Drawer Controls
    $("btnCloseInspector").addEventListener("click", () => {
      $("inspectorPane").classList.add("hidden");
      state.selectedNodeId = null;
      syncSelectedHighlight();
      requestAnimationFrame(() => fitDiagramToViewport());
    });
    $("btnCopyCode").addEventListener("click", async () => {
      if (!state.inspectorCode) return;
      await navigator.clipboard.writeText(state.inspectorCode);
      showToast("Copied file code");
    });
    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeAllPopovers();
        $("mermaidModal").classList.add("hidden");
        if (!$("inspectorPane").classList.contains("hidden")) {
          $("btnCloseInspector").click();
        }
      }
    });
  }

  async function init() {
    const savedBackdrop = localStorage.getItem("diagramin_canvas_theme");
    if (savedBackdrop === "midnight") {
      document.documentElement.setAttribute("data-canvas-theme", "midnight");
    }
    bindUi();
    window.addEventListener("popstate", () => {
      const t = initialTargetFromUrl();
      if (!t) {
        $("homeOverlay").classList.remove("hidden");
      } else {
        $("inputRepoTarget").value = t;
        runAnalyze({ useLlm: true, forceRefresh: false });
      }
    });

    const startTarget = initialTargetFromUrl();
    if (startTarget) {
      $("homeOverlay").classList.add("hidden");
      $("inputRepoTarget").value = startTarget;
      await Promise.all([loadLocalWorkspacesAndHealth(), runAnalyze({ useLlm: true, forceRefresh: false })]);
    } else {
      $("homeOverlay").classList.remove("hidden");
      await loadLocalWorkspacesAndHealth();
      $("inputHomeOmnibar").focus();
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
