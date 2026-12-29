/* DIAGRAMIN v2.0.2 Frontend Controller — Full 20-Capability Private Local 3D Studio */
(function () {
  "use strict";

  const POPOVER_IDS = ["popRepoSwitcher", "popViews", "popLenses", "popInfo", "popExport", "popRegen"];

  const state = {
    currentAnalysis: null,
    activeScene: null,
    activeNodeMap: null,
    drillStack: [],
    originalMermaid: "",
    viewMode: "3d", // "3d" | "sequence" | "er" | "deploy" | "mermaid"
    activeLens: "none", // "none" | "security" | "health" | "blast" | "trace" | "diff"
    diffByNode: {},
    activeChainSet: null,
    arrangeMode: false,
    positions: {},
    notes: {},
    selectedNodeId: null,
    inspectorCode: "",
    tourIndex: 0,
    tourTimer: null,
    lastLayout: null,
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
    POPOVER_IDS.forEach((id) => $(id)?.classList.add("hidden"));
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
    if (!path || path.startsWith("api/") || path.startsWith("static/")) return "";
    const parts = path.split("/");
    if (parts.length >= 2) return `${parts[0]}/${parts[1].replace(/\.md$/i, "")}`;
    if (parts.length === 1) return `local/${parts[0].replace(/\.md$/i, "")}`;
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
    let svgW = 1060, svgH = 720;
    const vb = svg.viewBox && svg.viewBox.baseVal;
    if (vb && vb.width > 0 && vb.height > 0) {
      svgW = vb.width;
      svgH = vb.height;
    } else {
      const bb = svg.getBoundingClientRect();
      if (bb.width > 0 && bb.height > 0) {
        svgW = bb.width / Math.max(state.zoom, 0.1);
        svgH = bb.height / Math.max(state.zoom, 0.1);
      }
    }

    const inspectorOpen = !$("inspectorPane").classList.contains("hidden");
    const rightReserve = inspectorOpen ? Math.min(475, vpRect.width * 0.43) : 24;
    const availW = Math.max(280, vpRect.width - rightReserve - 36);
    const availH = Math.max(240, vpRect.height - 52);

    const scale = Math.min(1.08, Math.max(0.32, Math.min(availW / svgW, availH / svgH)));
    state.zoom = scale;
    state.panX = Math.max(16, (vpRect.width - rightReserve - svgW * scale) / 2 + 10);
    state.panY = Math.max(18, (vpRect.height - svgH * scale) / 2 + 8);
    $("btnZoomFit").classList.add("active-fit");
    applyTransform();
  }

  function focusCameraOnCard(nid) {
    const vp = $("diagramViewport");
    const cardEl = $("diagramCanvas")?.querySelector(`g.card-3d[data-node-id="${nid}"]`);
    if (!vp || !cardEl) return;
    const cx = Number(cardEl.getAttribute("data-cx") || 0);
    const cy = Number(cardEl.getAttribute("data-cy") || 0);
    const rect = vp.getBoundingClientRect();
    state.zoom = 1.15;
    state.panX = rect.width / 2 - cx * state.zoom;
    state.panY = (rect.height - 80) / 2 - cy * state.zoom;
    $("btnZoomFit").classList.remove("active-fit");
    applyTransform();
  }

  function setExactZoom(targetZoom) {
    const vp = $("diagramViewport");
    if (!vp) return;
    const rect = vp.getBoundingClientRect();
    const cx = rect.width / 2, cy = rect.height / 2;
    const clamped = Math.min(2.6, Math.max(0.25, targetZoom));
    state.panX = cx - ((cx - state.panX) / state.zoom) * clamped;
    state.panY = cy - ((cy - state.panY) / state.zoom) * clamped;
    state.zoom = clamped;
    $("btnZoomFit").classList.remove("active-fit");
    applyTransform();
  }

  /* Compute per-card badges & active chain highlighting for Security, Health, Blast, Trace & Diff lenses */
  function computeLensDecorations() {
    const badges = {};
    const an = state.currentAnalysis;
    if (!an) return { badges, chain: null };

    if (state.activeLens === "security") {
      const secMap = an.security_surface?.by_node || {};
      Object.entries(secMap).forEach(([nid, s]) => {
        if (!s.badge) return;
        const tone = s.role === "trust_entry" ? "amber" : (s.role === "sensitive_sink" ? "crimson" : "emerald");
        badges[nid] = { text: s.badge, tone };
      });
    } else if (state.activeLens === "health") {
      const hMap = an.code_health?.by_node || {};
      Object.entries(hMap).forEach(([nid, h]) => {
        const tone = h.status === "cycle" ? "crimson" : (h.status === "hotspot" ? "amber" : (h.status === "orphan" ? "cyan" : "emerald"));
        badges[nid] = { text: h.badge, tone };
      });
    } else if (state.activeLens === "diff") {
      Object.entries(state.diffByNode || {}).forEach(([nid, st]) => {
        if (st === "added") badges[nid] = { text: "+ ADDED", tone: "emerald" };
        else if (st === "removed") badges[nid] = { text: "- REMOVED", tone: "crimson" };
        else badges[nid] = { text: "~ MODIFIED", tone: "amber" };
      });
    } else if (state.activeLens === "blast" && state.selectedNodeId) {
      // Reverse BFS upstream callers
      const chain = new Set([state.selectedNodeId]);
      badges[state.selectedNodeId] = { text: "TARGET", tone: "crimson" };
      let frontier = [state.selectedNodeId];
      let hop = 1;
      while (frontier.length && hop <= 5) {
        const next = [];
        frontier.forEach((cur) => {
          const inc = state.activeNodeMap?.[cur]?.incoming || [];
          inc.forEach((caller) => {
            if (!chain.has(caller.id)) {
              chain.add(caller.id);
              badges[caller.id] = { text: `IMPACT HOP ${hop}`, tone: hop === 1 ? "amber" : "violet" };
              next.push(caller.id);
            }
          });
        });
        frontier = next;
        hop += 1;
      }
      return { badges, chain };
    } else if (state.activeLens === "trace" && state.selectedNodeId) {
      // Full upstream + downstream connected chain
      const chain = new Set([state.selectedNodeId]);
      badges[state.selectedNodeId] = { text: "FOCUS", tone: "violet" };
      const walk = (dirKey) => {
        let q = [state.selectedNodeId];
        while (q.length) {
          const cur = q.shift();
          (state.activeNodeMap?.[cur]?.[dirKey] || []).forEach((nb) => {
            if (!chain.has(nb.id)) {
              chain.add(nb.id);
              q.push(nb.id);
            }
          });
        }
      };
      walk("incoming");
      walk("outgoing");
      return { badges, chain };
    }

    return { badges, chain: state.activeChainSet };
  }

  async function renderActiveDiagram(skipFit) {
    const container = $("diagramCanvas");
    if (!container || !state.currentAnalysis) return;
    container.innerHTML = "";

    if (state.viewMode === "3d" && state.activeScene && window.Diagram3DRenderer) {
      const { badges, chain } = computeLensDecorations();
      const rendered = window.Diagram3DRenderer.render3DArchitectureSvg(state.activeScene, {
        positions: state.drillStack.length === 0 ? state.positions : {},
        notesByNode: state.notes,
        badgesByNode: badges,
        activeChainSet: chain,
        arrangeMode: state.arrangeMode && state.drillStack.length === 0,
        getZoom: () => state.zoom,
        onNodeClick: (nid) => selectNode(nid),
        onNodeDblClick: (nid) => drillIntoNode(nid),
        onCardDragEnd: (nid, dx, dy) => {
          state.positions[nid] = { dx: Math.max(-3000, Math.min(3000, dx)), dy: Math.max(-3000, Math.min(3000, dy)) };
          renderActiveDiagram(true);
        }
      });
      state.lastLayout = rendered.layout;
      container.appendChild(rendered.svg);
      syncSelectedHighlight();
      if (!skipFit) requestAnimationFrame(() => fitDiagramToViewport());
      return;
    }

    // Mermaid perspectives (`sequence`, `er`, `deploy`, or custom `mermaid`)
    const extra = state.currentAnalysis.extra_diagrams || {};
    let mmdSrc = state.currentAnalysis.mermaid;
    if (state.viewMode === "sequence") mmdSrc = extra.sequence_mermaid || mmdSrc;
    else if (state.viewMode === "er") mmdSrc = extra.er_mermaid || mmdSrc;
    else if (state.viewMode === "deploy") mmdSrc = extra.deploy_mermaid || mmdSrc;

    initLocalMermaid();
    state.renderSeq += 1;
    try {
      const { svg } = await window.mermaid.render(`mmd_view_${state.renderSeq}`, mmdSrc);
      container.innerHTML = svg;
      const svgEl = container.querySelector("svg");
      if (svgEl) {
        const vb = svgEl.viewBox && svgEl.viewBox.baseVal;
        if (vb && vb.width > 0 && vb.height > 0) {
          svgEl.setAttribute("width", String(Math.ceil(vb.width)));
          svgEl.setAttribute("height", String(Math.ceil(vb.height)));
        }
        svgEl.style.maxWidth = "none";
      }
      syncSelectedHighlight();
      if (!skipFit) requestAnimationFrame(() => fitDiagramToViewport());
    } catch (err) {
      const pre = document.createElement("pre");
      pre.className = "insp-pre";
      pre.style.padding = "24px";
      pre.textContent = `Diagram syntax notice:\n${String(err)}`;
      container.appendChild(pre);
    }
  }

  /* 3-Level Drill-Down (`System -> Directory -> File Classes/Functions`) */
  async function drillIntoNode(nid) {
    const info = state.activeNodeMap?.[nid];
    if (!info || !state.currentAnalysis) return;
    if (info.id.startsWith("FN_")) {
      await selectNode(nid);
      return;
    }
    const repo = state.currentAnalysis.repo;
    const target = repo.source === "local" ? `local/${repo.slug.split("__")[1]}` : repo.display_name;
    try {
      const resp = await fetch("/api/drilldown", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          source_mode: repo.source,
          branch: repo.branch || "",
          subpath: repo.subpath || "",
          path: info.path,
          kind: info.kind === "dir" ? "dir" : "file"
        })
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data.detail || "Unable to drill into component");
        return;
      }
      state.drillStack.push({ scene: state.activeScene, nodeMap: state.activeNodeMap });
      state.activeScene = data.scene;
      state.activeNodeMap = data.node_map;
      state.viewMode = "3d";
      $("drillBreadcrumb").classList.remove("hidden");
      $("lblDrillPath").textContent = info.path;
      await renderActiveDiagram(false);
      showToast(`Zoomed inside ${info.path}`);
    } catch (err) {
      showToast(`Drill-down error: ${String(err)}`);
    }
  }

  function resetDrillDown() {
    if (!state.currentAnalysis) return;
    state.drillStack = [];
    state.activeScene = state.currentAnalysis.scene;
    state.activeNodeMap = state.currentAnalysis.node_map;
    $("drillBreadcrumb").classList.add("hidden");
    renderActiveDiagram(false);
  }

  /* Guided Interactive Camera Tour (`▶ Tour`) */
  function renderTourStep() {
    const steps = state.currentAnalysis?.guided_tour || [];
    if (!steps.length) return;
    state.tourIndex = ((state.tourIndex % steps.length) + steps.length) % steps.length;
    const st = steps[state.tourIndex];
    $("lblTourStepCounter").textContent = `STEP ${state.tourIndex + 1} / ${steps.length}`;
    $("lblTourTitle").textContent = st.title;
    $("lblTourCaption").textContent = st.caption;
    state.selectedNodeId = st.node_id;
    syncSelectedHighlight();
    focusCameraOnCard(st.node_id);
  }

  function stopTourAuto() {
    if (state.tourTimer) {
      clearInterval(state.tourTimer);
      state.tourTimer = null;
      $("btnTourPlay").textContent = "Auto ▶";
    }
  }

  function startGuidedTour() {
    if (!state.currentAnalysis?.guided_tour?.length) {
      showToast("Analyze a repository first to start the Guided Tour");
      return;
    }
    resetDrillDown();
    state.viewMode = "3d";
    $("inspectorPane").classList.add("hidden");
    $("tourHud").classList.remove("hidden");
    state.tourIndex = 0;
    renderActiveDiagram(true).then(() => renderTourStep());
  }

  /* Split-Pane Local Mermaid Live Studio */
  async function updateMermaidLivePreview() {
    const src = ($("textareaMermaidSource").value || "").trim();
    $("lblMmdLines").textContent = `${src ? src.split("\n").length : 0} lines`;
    const box = $("mermaidLivePreviewBox"), status = $("lblMmdStatus");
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
      if (svgEl) { svgEl.style.maxWidth = "100%"; svgEl.style.maxHeight = "100%"; svgEl.style.height = "auto"; }
      status.className = "mmd-status-ok";
      status.textContent = "● VALID MERMAID";
    } catch (err) {
      status.className = "mmd-status-err";
      status.textContent = `✕ ${String(err).split("\n")[0].slice(0, 72)}`;
    }
  }

  async function runMermaidAiRewrite() {
    const prompt = ($("inputMermaidAiPrompt").value || "").trim();
    const currentSrc = $("textareaMermaidSource").value || "";
    if (prompt.length < 2) {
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
      if (!resp.ok) { showToast(data.detail || "Local AI Mermaid edit failed"); return; }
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
    const info = state.activeNodeMap?.[nid];
    if (!info) return;
    state.selectedNodeId = nid;
    if (state.activeLens === "blast" || state.activeLens === "trace") {
      await renderActiveDiagram(true);
    } else {
      syncSelectedHighlight();
    }
    $("inputStickyNote").value = state.notes[nid] || "";
    await inspectRepoPath(info.path, info);
  }

  async function inspectRepoPath(relPath, nodeInfo) {
    if (!state.currentAnalysis) return;
    const repo = state.currentAnalysis.repo;
    const target = repo.source === "local" ? `local/${repo.slug.split("__")[1]}` : repo.display_name;
    try {
      const resp = await fetch("/api/file", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          source_mode: repo.source,
          branch: repo.branch || "",
          subpath: repo.subpath || "",
          path: relPath
        })
      });
      const data = await resp.json();
      if (!resp.ok) { showToast(data.detail || "Unable to open path"); return; }
      openInspector(data, nodeInfo);
    } catch (err) {
      showToast(`Failed reading file: ${String(err)}`);
    }
  }

  function openInspector(fileData, nodeInfo) {
    const pane = $("inspectorPane");
    const wasHidden = pane.classList.contains("hidden");
    pane.classList.remove("hidden");
    if (wasHidden) requestAnimationFrame(() => fitDiagramToViewport());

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
        h.style.fontSize = "10.5px"; h.style.fontWeight = "700"; h.style.color = "#746890";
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
      $("inspectorMeta").textContent = `Directory · ${(fileData.entries || []).length} items`;
      pre.textContent = "";
      state.inspectorCode = (fileData.entries || []).map((e) => e.path).join("\n");
      const list = document.createElement("div");
      (fileData.entries || []).forEach((ent) => {
        const btn = document.createElement("button");
        btn.className = "menu-item";
        btn.style.fontFamily = "var(--font-mono)"; btn.style.fontSize = "12px";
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
      $("inspectorMeta").textContent = `${fileData.redacted ? "OPSEC Shielded" : "Source File"} · ${(fileData.line_count || 0).toLocaleString()} lines`;
      state.inspectorCode = fileData.content || "";
      pre.textContent = (fileData.content || "").split("\n").map((ln, idx) => `${String(idx + 1).padStart(4, " ")} │ ${ln}`).join("\n");
      if (nodeInfo && nodeInfo.line && nodeInfo.line > 1) {
        const scrollWrap = pre.parentElement;
        if (scrollWrap) scrollWrap.scrollTop = Math.max(0, (nodeInfo.line - 3) * 18);
      }
    }
  }

  function setLens(lensKey, bannerText) {
    state.activeLens = lensKey;
    state.activeChainSet = null;
    if (lensKey === "none") {
      $("lensBanner").classList.add("hidden");
    } else {
      $("lensBanner").classList.remove("hidden");
      $("lblLensBanner").textContent = bannerText || `Lens: ${lensKey.toUpperCase()}`;
    }
    closeAllPopovers();
    renderActiveDiagram(true);
  }

  async function loadGitRefsAndSavedViews() {
    if (!state.currentAnalysis) return;
    const repo = state.currentAnalysis.repo;
    const target = repo.source === "local" ? `local/${repo.slug.split("__")[1]}` : repo.display_name;
    try {
      const [refsResp, viewsResp] = await Promise.all([
        fetch("/api/git/refs", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target, source_mode: repo.source, branch: repo.branch || "", subpath: repo.subpath || "" })
        }),
        fetch(`/api/views?repo_slug=${encodeURIComponent(repo.slug)}`)
      ]);
      if (refsResp.ok) {
        const r = await refsResp.json();
        const sel = $("selGitBaseRef");
        sel.innerHTML = "";
        const candidates = [...(r.tags || []), ...(r.branches || []), ...(r.recent_commits || []).map((c) => c.sha)];
        if (!candidates.length) candidates.push("HEAD~1");
        candidates.slice(0, 20).forEach((ref) => {
          const opt = document.createElement("option");
          opt.value = ref;
          opt.textContent = `Diff: ${ref} → HEAD`;
          sel.appendChild(opt);
        });
      }
      if (viewsResp.ok) {
        const vData = await viewsResp.json();
        const box = $("savedViewsList");
        box.innerHTML = "";
        (vData.views || []).forEach((v) => {
          const btn = document.createElement("button");
          btn.className = "menu-item";
          const sp = document.createElement("span");
          sp.textContent = `📌 ${v.view_name}`;
          btn.appendChild(sp);
          btn.addEventListener("click", () => {
            state.positions = v.positions || {};
            state.notes = v.notes || {};
            closeAllPopovers();
            renderActiveDiagram(true);
            showToast(`Loaded saved view "${v.view_name}"`);
          });
          box.appendChild(btn);
        });
      }
    } catch (_) {}
  }

  async function runAnalyze(opts) {
    const options = opts || {};
    const target = ($("inputRepoTarget").value || "").trim();
    if (!target) return;
    const subpath = ($("inputSubpath").value || "").trim();
    const useLlm = options.useLlm !== undefined ? Boolean(options.useLlm) : true;

    closeAllPopovers();
    stopTourAuto();
    $("tourHud").classList.add("hidden");
    $("badgePrivacyStatus").textContent = useLlm ? "GENERATING · LOCAL AI..." : "SCANNING LOCAL AST...";

    try {
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          source_mode: $("selectSourceMode").value,
          subpath,
          direction: "TD",
          use_llm: useLlm,
          custom_prompt: ($("inputCustomPrompt").value || "").trim(),
          force_refresh: Boolean(options.forceRefresh)
        })
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data.detail || "Repository scan failed");
        $("badgePrivacyStatus").textContent = "100% LOCAL · PQC v2";
        return;
      }

      state.currentAnalysis = data;
      state.activeScene = data.scene;
      state.activeNodeMap = data.node_map;
      state.drillStack = [];
      state.positions = {};
      state.notes = {};
      state.activeChainSet = null;
      state.originalMermaid = data.mermaid || "";
      state.selectedNodeId = null;

      $("drillBreadcrumb").classList.add("hidden");
      $("inspectorPane").classList.add("hidden");
      $("homeOverlay").classList.add("hidden");
      $("btnCloseHomeOverlay").classList.remove("hidden");
      $("inputRepoTarget").value = data.repo.source === "archive" ? data.repo.display_name : `${data.repo.owner}/${data.repo.repo}`;
      $("inputHomeOmnibar").value = data.repo.github_url || data.repo.display_name;

      $("lblOwner").textContent = data.repo.owner;
      $("lblRepo").textContent = data.repo.subpath ? `${data.repo.repo}/${data.repo.subpath}` : data.repo.repo;
      $("infoRepoTitle").textContent = `${data.repo.display_name}${data.repo.branch ? " · " + data.repo.branch : ""}`;
      $("infoStatsBadge").textContent = `${data.stats.total_files.toLocaleString()} files · ${data.stats.total_lines.toLocaleString()} LOC`;
      $("infoSummaryText").textContent = data.summary;

      const llmMeta = data.llm_meta || {};
      if (llmMeta.used) {
        const secs = llmMeta.latency_ms ? `${(llmMeta.latency_ms / 1000).toFixed(1)}s` : "cached";
        $("infoLlmBadge").textContent = `✦ Generated by Local AI (127.0.0.1 · ${data.cached ? "Cached" : secs})`;
        $("badgePrivacyStatus").textContent = "100% LOCAL · PQC v2";
      } else {
        $("infoLlmBadge").textContent = `⚡ Local AST + Tree-Sitter (${llmMeta.note || "0 GPU"})`;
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

      if (data.repo.source !== "archive") {
        const urlSlug = data.repo.source === "local" && data.repo.owner === "local" ? `/local/${data.repo.repo}` : `/${data.repo.owner}/${data.repo.repo}`;
        if (window.location.pathname !== urlSlug) {
          window.history.pushState({ target: data.repo.display_name }, "", urlSlug);
        }
      }

      await renderActiveDiagram(false);
      loadGitRefsAndSavedViews();
      if (options.toast) showToast(options.toast);
    } catch (err) {
      $("badgePrivacyStatus").textContent = "100% LOCAL · PQC v2";
      showToast(`Analysis error: ${String(err)}`);
    }
  }

  /* Export Suite */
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

  async function downloadServerExport(fmt, ext) {
    closeAllPopovers();
    if (!state.currentAnalysis) return;
    const repo = state.currentAnalysis.repo;
    const target = repo.source === "local" ? `local/${repo.slug.split("__")[1]}` : repo.display_name;
    const svgObj = serializeExportSvg();
    const resp = await fetch("/api/export/format", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target,
        source_mode: repo.source,
        branch: repo.branch || "",
        subpath: repo.subpath || "",
        format: fmt,
        svg_markup: svgObj ? svgObj.xml : ""
      })
    });
    if (!resp.ok) { showToast("Export failed"); return; }
    const blob = await resp.blob();
    const name = (repo.repo || "diagram").toLowerCase();
    downloadBlob(blob, `${name}${ext}`);
    showToast(`Exported ${name}${ext}`);
  }

  function openSbomModal() {
    closeAllPopovers();
    const sbom = state.currentAnalysis?.sbom;
    if (!sbom) { showToast("Analyze a repository first"); return; }
    $("lblSbomSubtitle").textContent = `License: ${sbom.repository_license} (${sbom.license_posture}) · ${sbom.total_dependencies} third-party dependencies`;
    const tbody = $("tbodySbomRows");
    tbody.innerHTML = "";
    if (!sbom.packages || !sbom.packages.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4; td.style.padding = "14px"; td.textContent = "Zero external manifest dependencies detected.";
      tr.appendChild(td); tbody.appendChild(tr);
    } else {
      sbom.packages.forEach((p) => {
        const tr = document.createElement("tr");
        tr.style.borderBottom = "1px solid #EEE7FA";
        [p.ecosystem, p.name, p.version, p.manifest].forEach((val, idx) => {
          const td = document.createElement("td");
          td.style.padding = "7px 12px";
          if (idx === 1 || idx === 2) td.style.fontFamily = "var(--font-mono)";
          td.textContent = val;
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }
    $("sbomModal").classList.remove("hidden");
  }

  function makeRepoChip(label, targetValue, badgeText, sourceMode) {
    const chip = document.createElement("button");
    chip.className = "repo-pick-chip";
    chip.textContent = label;
    if (badgeText) {
      const b = document.createElement("span");
      b.style.fontSize = "10px"; b.style.color = "#7C6F9B";
      b.textContent = badgeText;
      chip.appendChild(b);
    }
    chip.addEventListener("click", () => {
      $("inputRepoTarget").value = targetValue;
      $("inputHomeOmnibar").value = targetValue;
      $("inputSubpath").value = ($("inputHomeSubpath").value || "").trim();
      if (sourceMode) $("selectSourceMode").value = sourceMode;
      runAnalyze({ useLlm: true, forceRefresh: false });
    });
    return chip;
  }

  async function loadLocalWorkspacesAndHealth() {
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
          ? `PQC ML-KEM-1024 PAT active: ${g.masked_pat}`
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
          if (ghChipBox) ghChipBox.appendChild(makeRepoChip(r.full_name, r.full_name, r.private ? "Private" : "Public", "auto"));
          if (switcherList) {
            const item = document.createElement("button");
            item.className = "menu-item";
            const left = document.createElement("span"); left.textContent = r.full_name;
            const right = document.createElement("span"); right.className = "menu-sub"; right.textContent = r.private ? "Private" : "Public";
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
          if (localChipBox) localChipBox.appendChild(makeRepoChip(proj.name, targetSlug, "Local", "local"));
          if (switcherList) {
            const item = document.createElement("button");
            item.className = "menu-item";
            const left = document.createElement("span"); left.textContent = `local/${proj.name}`;
            const right = document.createElement("span"); right.className = "menu-sub"; right.textContent = "Local";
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
    // Home Launcher & Archive Upload
    const openHomeOverlay = () => {
      closeAllPopovers();
      $("homeOverlay").classList.remove("hidden");
      if (state.currentAnalysis) $("btnCloseHomeOverlay").classList.remove("hidden");
      $("inputHomeOmnibar").focus();
    };
    $("btnHomeLauncher").addEventListener("click", openHomeOverlay);
    $("imgHeaderMascot")?.addEventListener("click", openHomeOverlay);
    $("btnCloseHomeOverlay").addEventListener("click", () => $("homeOverlay").classList.add("hidden"));
    const launchFromHome = () => {
      const val = ($("inputHomeOmnibar").value || "").trim();
      if (!val) { showToast("Paste any Git URL or owner/repo"); return; }
      $("inputRepoTarget").value = val;
      $("inputSubpath").value = ($("inputHomeSubpath").value || "").trim();
      $("selectSourceMode").value = val.toLowerCase().startsWith("local/") ? "local" : "auto";
      runAnalyze({ useLlm: true, forceRefresh: false });
    };
    $("btnHomeGenerate").addEventListener("click", launchFromHome);
    $("inputHomeOmnibar").addEventListener("keydown", (e) => { if (e.key === "Enter") launchFromHome(); });

    $("inputArchiveFile").addEventListener("change", async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      if (file.size > 16 * 1024 * 1024) { showToast("Archive exceeds 16 MiB upload limit"); return; }
      const fd = new FormData();
      fd.append("file", file);
      showToast("Unpacking archive inside sandbox...");
      const resp = await fetch("/api/upload-archive", { method: "POST", body: fd });
      const data = await resp.json();
      e.target.value = "";
      if (!resp.ok) { showToast(data.detail || "Archive upload rejected"); return; }
      $("inputRepoTarget").value = data.target;
      $("selectSourceMode").value = "archive";
      runAnalyze({ useLlm: true, forceRefresh: true, toast: "Mapped air-gapped archive" });
    });

    // Popovers
    [
      ["btnRepoSwitcher", "popRepoSwitcher"],
      ["btnViewsMenu", "popViews"],
      ["btnLensesMenu", "popLenses"],
      ["btnInfoMenu", "popInfo"],
      ["btnExportMenu", "popExport"],
      ["btnRegenMenu", "popRegen"]
    ].forEach(([btnId, popId]) => {
      $(btnId).addEventListener("click", (e) => { e.stopPropagation(); togglePopover(popId); });
      $(popId).addEventListener("click", (e) => e.stopPropagation());
    });
    document.addEventListener("click", () => closeAllPopovers());

    $("btnGoRepo").addEventListener("click", () => runAnalyze({ useLlm: true, forceRefresh: false }));
    $("inputRepoTarget").addEventListener("keydown", (e) => { if (e.key === "Enter") runAnalyze({ useLlm: true, forceRefresh: false }); });

    // Views Menu (Multiple Diagram Types + Arrange Mode + Saved Views)
    document.querySelectorAll("[data-view-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.viewMode = btn.getAttribute("data-view-mode");
        closeAllPopovers();
        renderActiveDiagram(false);
      });
    });
    $("actToggleArrange").addEventListener("click", () => {
      state.arrangeMode = !state.arrangeMode;
      $("lblArrangeToggle").textContent = state.arrangeMode ? "✓ Dragging Enabled (Click to Lock)" : "Pin Cards & Sticky Notes";
      closeAllPopovers();
      renderActiveDiagram(true);
      showToast(state.arrangeMode ? "Drag any 3D card to rearrange layout" : "Locked 3D card positions");
    });
    $("btnSaveView").addEventListener("click", async () => {
      if (!state.currentAnalysis) return;
      const vname = ($("inputViewName").value || "").trim();
      if (!vname) { showToast("Enter a view name first"); return; }
      const resp = await fetch("/api/views", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo_slug: state.currentAnalysis.repo.slug,
          view_name: vname,
          positions: state.positions,
          notes: state.notes
        })
      });
      if (resp.ok) {
        $("inputViewName").value = "";
        await loadGitRefsAndSavedViews();
        showToast(`Saved view "${vname}" (HMAC-SHA-384 protected)`);
      } else {
        const err = await resp.json().catch(() => ({}));
        showToast(err.detail || "Invalid view name");
      }
    });

    // Lenses Menu
    document.querySelectorAll("[data-lens]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const lk = btn.getAttribute("data-lens");
        const titles = {
          security: "Security Lens: Entry Boundaries, Sinks & Crypto",
          health: "Code-Health Lens: Circular Deps & Coupling Hotspots",
          blast: "Blast-Radius Lens: Click any card to trace upstream impact",
          trace: "Flow-Tracer Lens: Click any card to isolate end-to-end path"
        };
        setLens(lk, titles[lk]);
      });
    });
    $("btnClearLens").addEventListener("click", () => setLens("none"));
    $("actOpenSbomModal").addEventListener("click", openSbomModal);
    $("btnCloseSbomModal").addEventListener("click", () => $("sbomModal").classList.add("hidden"));

    // Git Diff & Time-Travel
    $("btnRunGitDiff").addEventListener("click", async () => {
      if (!state.currentAnalysis) return;
      const repo = state.currentAnalysis.repo;
      const target = repo.source === "local" ? `local/${repo.slug.split("__")[1]}` : repo.display_name;
      const baseRef = $("selGitBaseRef").value || "HEAD~1";
      const resp = await fetch("/api/git/diff", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, source_mode: repo.source, subpath: repo.subpath || "", base_ref: baseRef, head_ref: "HEAD" })
      });
      const data = await resp.json();
      if (!resp.ok) { showToast(data.detail || "Git diff unavailable"); return; }
      state.diffByNode = data.node_diff || {};
      setLens("diff", `Git Diff (${baseRef} → HEAD): ${data.changed_files_count} changed file(s)`);
    });

    // Grounded Local AI Codebase Q&A
    const askRepo = async () => {
      if (!state.currentAnalysis) return;
      const q = ($("inputRepoQuestion").value || "").trim();
      if (q.length < 2) return;
      const repo = state.currentAnalysis.repo;
      const target = repo.source === "local" ? `local/${repo.slug.split("__")[1]}` : repo.display_name;
      $("btnAskRepo").disabled = true;
      const box = $("boxRepoAnswer");
      box.classList.remove("hidden");
      box.textContent = "Analyzing repository components locally...";
      try {
        const resp = await fetch("/api/qa", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target, source_mode: repo.source, branch: repo.branch || "", subpath: repo.subpath || "", question: q })
        });
        const data = await resp.json();
        if (!resp.ok) { box.textContent = data.detail || "Q&A failed"; return; }
        box.textContent = data.answer;
        if (data.highlight_nodes && data.highlight_nodes.length) {
          state.activeChainSet = new Set(data.highlight_nodes);
          $("lensBanner").classList.remove("hidden");
          $("lblLensBanner").textContent = `Q&A Highlighted ${data.highlight_nodes.length} component(s)`;
          renderActiveDiagram(true);
        }
      } finally {
        $("btnAskRepo").disabled = false;
      }
    };
    $("btnAskRepo").addEventListener("click", askRepo);
    $("inputRepoQuestion").addEventListener("keydown", (e) => { if (e.key === "Enter") askRepo(); });

    // Drill-Down Breadcrumb & Button
    $("btnDrillReset").addEventListener("click", resetDrillDown);
    $("btnDrillInside").addEventListener("click", () => { if (state.selectedNodeId) drillIntoNode(state.selectedNodeId); });
    $("btnSaveNote").addEventListener("click", () => {
      if (!state.selectedNodeId) return;
      const txt = ($("inputStickyNote").value || "").trim();
      if (txt) state.notes[state.selectedNodeId] = txt;
      else delete state.notes[state.selectedNodeId];
      renderActiveDiagram(true);
      showToast(txt ? "Pinned note to card (save view under Views ▾ to persist)" : "Cleared card note");
    });

    // Guided Tour Controls
    $("btnStartTour").addEventListener("click", startGuidedTour);
    $("btnTourNext").addEventListener("click", () => { stopTourAuto(); state.tourIndex += 1; renderTourStep(); });
    $("btnTourPrev").addEventListener("click", () => { stopTourAuto(); state.tourIndex -= 1; renderTourStep(); });
    $("btnTourPlay").addEventListener("click", () => {
      if (state.tourTimer) {
        stopTourAuto();
      } else {
        $("btnTourPlay").textContent = "Pause ❚❚";
        state.tourTimer = setInterval(() => { state.tourIndex += 1; renderTourStep(); }, 3600);
      }
    });
    $("btnTourClose").addEventListener("click", () => { stopTourAuto(); $("tourHud").classList.add("hidden"); fitDiagramToViewport(); });

    // Focus AI Bar & Regenerate
    $("actToggleFocusBar").addEventListener("click", () => {
      closeAllPopovers();
      $("focusBar").classList.toggle("hidden");
      if (!$("focusBar").classList.contains("hidden")) $("inputCustomPrompt").focus();
    });
    $("btnRunFocus").addEventListener("click", () => { state.viewMode = "3d"; runAnalyze({ useLlm: true, forceRefresh: true, toast: "Local AI focused 3D diagram" }); });
    $("inputCustomPrompt").addEventListener("keydown", (e) => { if (e.key === "Enter") { state.viewMode = "3d"; runAnalyze({ useLlm: true, forceRefresh: true, toast: "Local AI focused 3D diagram" }); } });
    $("btnResetFocus").addEventListener("click", () => { $("inputCustomPrompt").value = ""; $("focusBar").classList.add("hidden"); runAnalyze({ useLlm: true, forceRefresh: false }); });
    $("actRegenAi").addEventListener("click", () => { state.viewMode = "3d"; runAnalyze({ useLlm: true, forceRefresh: true, toast: "Regenerated with Local AI" }); });
    $("actRegenFast").addEventListener("click", () => { state.viewMode = "3d"; runAnalyze({ useLlm: false, forceRefresh: true, toast: "Regenerated via instant AST scan" }); });

    // Exports
    $("actExportPng").addEventListener("click", exportPng);
    $("actExportSvg").addEventListener("click", () => exportSvg(null));
    $("actExportHtml").addEventListener("click", () => downloadServerExport("standalone_html", "-interactive.html"));
    $("actExportOnboarding").addEventListener("click", () => downloadServerExport("onboarding_zip", "-onboarding-docs.zip"));
    $("actExportDrawio").addEventListener("click", () => downloadServerExport("drawio", ".drawio"));
    $("actExportExcalidraw").addEventListener("click", () => downloadServerExport("excalidraw", ".excalidraw"));
    $("actExportAttestation").addEventListener("click", () => downloadServerExport("attestation", "-pqc-attestation.json"));
    $("actDownloadMmd").addEventListener("click", () => {
      closeAllPopovers();
      const src = state.currentAnalysis?.mermaid || "";
      if (!src) return;
      downloadBlob(new Blob([src], { type: "text/plain;charset=utf-8" }), `${(state.currentAnalysis?.repo?.repo || "diagram").toLowerCase()}.mmd`);
    });
    $("actOpenMarkdown").addEventListener("click", () => {
      closeAllPopovers();
      const r = state.currentAnalysis?.repo;
      if (!r || r.source === "archive") return;
      window.open(r.source === "local" && r.owner === "local" ? `/local/${r.repo}.md` : `/${r.owner}/${r.repo}.md`, "_blank", "noopener");
    });

    // Split-Pane Mermaid Live Studio
    $("btnEditMermaid").addEventListener("click", () => {
      $("textareaMermaidSource").value = state.currentAnalysis?.mermaid || "";
      $("mermaidModal").classList.remove("hidden");
      updateMermaidLivePreview();
    });
    $("btnCloseMermaidModal").addEventListener("click", () => $("mermaidModal").classList.add("hidden"));
    $("textareaMermaidSource").addEventListener("input", () => { clearTimeout(state.livePreviewTimer); state.livePreviewTimer = setTimeout(updateMermaidLivePreview, 180); });
    $("btnRunMermaidAi").addEventListener("click", runMermaidAiRewrite);
    $("inputMermaidAiPrompt").addEventListener("keydown", (e) => { if (e.key === "Enter") runMermaidAiRewrite(); });
    $("btnResetMermaidSource").addEventListener("click", () => { $("textareaMermaidSource").value = state.originalMermaid; updateMermaidLivePreview(); });
    $("btnMmdExportSvg").addEventListener("click", () => { const s = $("mermaidLivePreviewBox")?.querySelector("svg"); if (s) exportSvg(s); });
    $("btnCopyModalMermaid").addEventListener("click", async () => { await navigator.clipboard.writeText($("textareaMermaidSource").value || ""); showToast("Copied Mermaid source"); });
    $("btnRenderCustomMermaid").addEventListener("click", async () => {
      if (state.currentAnalysis) state.currentAnalysis.mermaid = $("textareaMermaidSource").value;
      state.viewMode = "mermaid";
      $("mermaidModal").classList.add("hidden");
      await renderActiveDiagram(false);
    });
    $("btnBackTo3D").addEventListener("click", async () => {
      state.viewMode = "3d";
      $("mermaidModal").classList.add("hidden");
      await renderActiveDiagram(false);
    });

    // PQC GitHub PAT & Backdrop
    $("btnSavePat").addEventListener("click", async () => {
      const pat = ($("inputGithubPat").value || "").trim();
      const resp = await fetch("/api/settings/github", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ use_local_gh_cli: $("chkUseGhCli").checked, github_pat: pat || null, clear_pat: false })
      });
      if (resp.ok) {
        $("inputGithubPat").value = "";
        await loadLocalWorkspacesAndHealth();
        showToast("Sealed PAT in CNSA 2.0 ML-KEM-1024 PQC vault");
      }
    });
    $("chkUseGhCli").addEventListener("change", async () => {
      await fetch("/api/settings/github", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ use_local_gh_cli: $("chkUseGhCli").checked, clear_pat: false })
      });
    });
    $("btnThemeLavender").addEventListener("click", () => { document.documentElement.setAttribute("data-canvas-theme", "lavender"); localStorage.setItem("diagramin_canvas_theme", "lavender"); });
    $("btnThemeMidnight").addEventListener("click", () => { document.documentElement.setAttribute("data-canvas-theme", "midnight"); localStorage.setItem("diagramin_canvas_theme", "midnight"); });

    // Zoom & Pan
    $("btnZoomIn").addEventListener("click", () => setExactZoom(state.zoom * 1.16));
    $("btnZoomOut").addEventListener("click", () => setExactZoom(state.zoom / 1.16));
    $("btnZoomFit").addEventListener("click", fitDiagramToViewport);
    $("btnZoom100").addEventListener("click", () => setExactZoom(1.0));
    $("btnFullscreen").addEventListener("click", () => {
      if (!document.fullscreenElement) $("stageOuter").requestFullscreen?.();
      else document.exitFullscreen?.();
    });
    window.addEventListener("resize", () => requestAnimationFrame(fitDiagramToViewport));

    const vp = $("diagramViewport");
    vp.addEventListener("wheel", (e) => {
      e.preventDefault();
      const next = Math.min(2.8, Math.max(0.25, state.zoom * (e.deltaY < 0 ? 1.09 : 0.92)));
      const rect = vp.getBoundingClientRect();
      const mx = e.clientX - rect.left, my = e.clientY - rect.top;
      state.panX = mx - ((mx - state.panX) / state.zoom) * next;
      state.panY = my - ((my - state.panY) / state.zoom) * next;
      state.zoom = next;
      $("btnZoomFit").classList.remove("active-fit");
      applyTransform();
    }, { passive: false });

    vp.addEventListener("mousedown", (e) => {
      if (e.button !== 0 || e.target.closest("g.clickable-node")) return;
      state.isPanning = true; state.panStartX = e.clientX - state.panX; state.panStartY = e.clientY - state.panY;
      vp.classList.add("panning");
    });
    window.addEventListener("mousemove", (e) => {
      if (!state.isPanning) return;
      state.panX = e.clientX - state.panStartX; state.panY = e.clientY - state.panStartY;
      applyTransform();
    });
    window.addEventListener("mouseup", () => { if (state.isPanning) { state.isPanning = false; vp.classList.remove("panning"); } });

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
        $("sbomModal").classList.add("hidden");
        stopTourAuto();
        $("tourHud").classList.add("hidden");
        if (!$("inspectorPane").classList.contains("hidden")) $("btnCloseInspector").click();
      }
    });
  }

  async function init() {
    if (localStorage.getItem("diagramin_canvas_theme") === "midnight") {
      document.documentElement.setAttribute("data-canvas-theme", "midnight");
    }
    bindUi();
    window.addEventListener("popstate", () => {
      const t = initialTargetFromUrl();
      if (!t) $("homeOverlay").classList.remove("hidden");
      else { $("inputRepoTarget").value = t; runAnalyze({ useLlm: true, forceRefresh: false }); }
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
