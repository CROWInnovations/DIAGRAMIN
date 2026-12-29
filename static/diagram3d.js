/* DIAGRAMIN v2.0.1 — 3D Pastel Tactile Architecture SVG Renderer
 *
 * Supports:
 * - 3D shaded actor spheres, pastel domain trays, 3D beveled cards, and rounded
 *   9px orthogonal obstacle-aware connectors.
 * - Double-click 3-level drill-down (System -> Folder -> File Functions/Classes).
 * - Analytical Lens overlays (Security Attack Surface, Code Health / Tarjan Cycles,
 *   Blast Radius hop distance, End-to-End Flow Trace dimming, and Git Diff badges).
 * - Interactive Drag-to-Pin custom card offsets (`positions[nid] = {dx, dy}`) and
 *   Sticky-Note indicators (`notes[nid]`), 100% XSS-safe via createElementNS/textContent.
 */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const PALETTES = {
    rose: {
      groupTop: "#F8E1E5", groupBot: "#F3D3D9", groupBorder: "#E5B7C0", groupTitle: "#825760",
      cardTop: "#FFFFFF", cardMid: "#FFFDFE", cardBot: "#F6E2E6", cardBorder: "#E2BAC2", cardLip: "#D2A6B0"
    },
    sand: {
      groupTop: "#FCEAD9", groupBot: "#F7DBC3", groupBorder: "#E4BA97", groupTitle: "#7A573B",
      cardTop: "#FFFFFF", cardMid: "#FFFDFA", cardBot: "#FCE8D7", cardBorder: "#E5BE9D", cardLip: "#D4AA87"
    },
    periwinkle: {
      groupTop: "#E1E8FC", groupBot: "#D5DFFA", groupBorder: "#B7C7EF", groupTitle: "#526391",
      cardTop: "#FFFFFF", cardMid: "#FCFDFE", cardBot: "#E7EEFC", cardBorder: "#BAC8EE", cardLip: "#A7B9E6"
    },
    mint: {
      groupTop: "#D8F5E2", groupBot: "#C7EED5", groupBorder: "#9ED6B3", groupTitle: "#3E6F52",
      cardTop: "#FFFFFF", cardMid: "#FAFFFC", cardBot: "#DFF6E7", cardBorder: "#A3DAB8", cardLip: "#8EC7A4"
    },
    lilac: {
      groupTop: "#EAE0FE", groupBot: "#DECFFE", groupBorder: "#BFA9F2", groupTitle: "#5D458E",
      cardTop: "#FFFFFF", cardMid: "#FDFBFF", cardBot: "#EDE4FE", cardBorder: "#C2ADF2", cardLip: "#AD96E4"
    },
    aqua: {
      groupTop: "#DCF1F6", groupBot: "#CFEAF1", groupBorder: "#ADD6E2", groupTitle: "#4A7583",
      cardTop: "#FFFFFF", cardMid: "#FCFEFF", cardBot: "#E4F4F8", cardBorder: "#B1D8E4", cardLip: "#9CC8D6"
    }
  };

  const BADGE_COLORS = {
    emerald: { fill: "#D1FAE5", stroke: "#10B981", text: "#065F46" },
    amber: { fill: "#FEF3C7", stroke: "#F59E0B", text: "#92400E" },
    crimson: { fill: "#FFE4E6", stroke: "#F43F5E", text: "#9F1239" },
    violet: { fill: "#EDE9FE", stroke: "#8B5CF6", text: "#5B21B6" },
    cyan: { fill: "#E0F2FE", stroke: "#0284C7", text: "#075985" }
  };

  function el(tag, attrs, parent) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) node.setAttribute(k, String(v));
      }
    }
    if (parent) parent.appendChild(node);
    return node;
  }

  function roundedOrthogonalPath(pts, radius) {
    if (!pts || pts.length < 2) return "";
    const clean = [pts[0]];
    for (let i = 1; i < pts.length; i++) {
      const prev = clean[clean.length - 1];
      if (Math.hypot(pts[i][0] - prev[0], pts[i][1] - prev[1]) > 0.5) {
        clean.push(pts[i]);
      }
    }
    if (clean.length === 1) return "";
    if (clean.length === 2) {
      return `M ${clean[0][0].toFixed(1)} ${clean[0][1].toFixed(1)} L ${clean[1][0].toFixed(1)} ${clean[1][1].toFixed(1)}`;
    }
    let d = `M ${clean[0][0].toFixed(1)} ${clean[0][1].toFixed(1)}`;
    for (let i = 1; i < clean.length - 1; i++) {
      const p0 = clean[i - 1], p1 = clean[i], p2 = clean[i + 1];
      const dx1 = p1[0] - p0[0], dy1 = p1[1] - p0[1], len1 = Math.hypot(dx1, dy1);
      const dx2 = p2[0] - p1[0], dy2 = p2[1] - p1[1], len2 = Math.hypot(dx2, dy2);
      const r = Math.min(radius, len1 * 0.45, len2 * 0.45);
      if (r < 1.0) {
        d += ` L ${p1[0].toFixed(1)} ${p1[1].toFixed(1)}`;
        continue;
      }
      const inX = p1[0] - (dx1 / len1) * r, inY = p1[1] - (dy1 / len1) * r;
      const outX = p1[0] + (dx2 / len2) * r, outY = p1[1] + (dy2 / len2) * r;
      d += ` L ${inX.toFixed(1)} ${inY.toFixed(1)} Q ${p1[0].toFixed(1)} ${p1[1].toFixed(1)} ${outX.toFixed(1)} ${outY.toFixed(1)}`;
    }
    const last = clean[clean.length - 1];
    d += ` L ${last[0].toFixed(1)} ${last[1].toFixed(1)}`;
    return d;
  }

  function layoutGroupInternal(group) {
    const CARD_W = 192, CARD_H = 56, PAD_X = 22, PAD_TOP = 38, PAD_BOT = 22, GAP_X = 18, GAP_Y = 44;
    const cards = group.cards || [];
    const n = cards.length;
    const rows = n <= 2 ? [cards] : (n === 3 ? [cards.slice(0, 2), cards.slice(2, 3)] : [cards.slice(0, 3), cards.slice(3)]);
    const maxCols = Math.max(...rows.map((r) => r.length), 1);
    const groupW = PAD_X * 2 + maxCols * CARD_W + (maxCols - 1) * GAP_X;
    const groupH = PAD_TOP + rows.length * CARD_H + (rows.length - 1) * GAP_Y + PAD_BOT;

    const relCards = [];
    rows.forEach((rowCards, rIdx) => {
      const rowW = rowCards.length * CARD_W + (rowCards.length - 1) * GAP_X;
      const startX = (groupW - rowW) / 2;
      const y = PAD_TOP + rIdx * (CARD_H + GAP_Y);
      rowCards.forEach((c, cIdx) => {
        relCards.push({ ...c, relX: startX + cIdx * (CARD_W + GAP_X), relY: y, w: CARD_W, h: CARD_H, rowInGroup: rIdx });
      });
    });
    return { ...group, w: groupW, h: groupH, relCards };
  }

  function computeSpatialLayout(scene, positions) {
    const posMap = positions || {};
    const rawGroups = (scene.groups || []).map(layoutGroupInternal);
    const tier1 = rawGroups.filter((g) => g.tier === 1);
    const tier2 = rawGroups.filter((g) => g.tier === 2);
    const tier3 = rawGroups.filter((g) => g.tier >= 3);

    const TIER_GAP_1_2 = 84, TIER_GAP_2_3 = 96, SIDE_GAP_T3 = 110;
    const t1W = tier1.reduce((acc, g) => acc + g.w, 0) + Math.max(0, tier1.length - 1) * 48;
    const t2W = tier2.reduce((acc, g) => acc + g.w, 0) + Math.max(0, tier2.length - 1) * 48;
    const t3W = tier3.reduce((acc, g) => acc + g.w, 0) + Math.max(0, tier3.length - 1) * SIDE_GAP_T3;

    const canvasW = Math.max(1060, Math.max(t1W, t2W + 260, t3W) + 140);
    const centerX = canvasW / 2;

    let cursorY = 34;
    const actors = (scene.actors || []).map((a, idx, arr) => {
      const spacing = 136;
      const totalSpan = (arr.length - 1) * spacing;
      return { ...a, cx: centerX - totalSpan / 2 + idx * spacing, cy: cursorY + 40, r: 40 };
    });
    if (actors.length > 0) cursorY += 80 + 66;

    const placedGroups = [];
    const cardBoxes = {};
    const groupById = {};

    const placeRow = (rowGroups, gapX) => {
      if (!rowGroups.length) return 0;
      const rowW = rowGroups.reduce((s, g) => s + g.w, 0) + (rowGroups.length - 1) * gapX;
      let gx = centerX - rowW / 2;
      let maxH = 0;
      rowGroups.forEach((g) => {
        const pg = { ...g, x: gx, y: cursorY };
        maxH = Math.max(maxH, g.h);
        g.relCards.forEach((rc) => {
          const off = posMap[rc.id] || { dx: 0, dy: 0 };
          const ax = gx + rc.relX + (Number(off.dx) || 0);
          const ay = cursorY + rc.relY + (Number(off.dy) || 0);
          cardBoxes[rc.id] = {
            ...rc, groupId: g.id, groupTier: g.tier, palette: g.palette,
            x: ax, y: ay, cx: ax + rc.w / 2, cy: ay + rc.h / 2
          };
        });
        placedGroups.push(pg);
        groupById[g.id] = pg;
        gx += g.w + gapX;
      });
      return maxH;
    };

    const h1 = placeRow(tier1, 48);
    const corridor1Top = cursorY + h1;
    if (h1 > 0) cursorY += h1 + TIER_GAP_1_2;

    const tier2Top = cursorY;
    const h2 = placeRow(tier2, 48);
    const corridor2Top = cursorY + h2;
    if (h2 > 0) cursorY += h2 + TIER_GAP_2_3;

    const h3 = placeRow(tier3, SIDE_GAP_T3);
    const canvasH = cursorY + h3 + 56;

    let t2Obstacle = null;
    if (tier2.length > 0) {
      const t2Placed = placedGroups.filter((g) => g.tier === 2);
      t2Obstacle = {
        left: Math.min(...t2Placed.map((g) => g.x)),
        right: Math.max(...t2Placed.map((g) => g.x + g.w)),
        top: tier2Top,
        bottom: corridor2Top
      };
    }

    return {
      width: canvasW, height: Math.max(560, canvasH), centerX, actors,
      groups: placedGroups, cardBoxes, groupById, corridor1Top, corridor2Top, t2Obstacle
    };
  }

  function buildDefs(svg) {
    const defs = el("defs", {}, svg);
    const fCard = el("filter", { id: "fx-card-3d", x: "-12%", y: "-12%", width: "124%", height: "134%" }, defs);
    el("feDropShadow", { dx: "0", dy: "4", stdDeviation: "4", "flood-color": "#443468", "flood-opacity": "0.14" }, fCard);
    const fGrp = el("filter", { id: "fx-group-3d", x: "-8%", y: "-8%", width: "116%", height: "120%" }, defs);
    el("feDropShadow", { dx: "0", dy: "3", stdDeviation: "5.5", "flood-color": "#513E7A", "flood-opacity": "0.08" }, fGrp);
    const fAct = el("filter", { id: "fx-actor-3d", x: "-20%", y: "-20%", width: "140%", height: "145%" }, defs);
    el("feDropShadow", { dx: "0", dy: "4", stdDeviation: "4", "flood-color": "#4A3A75", "flood-opacity": "0.17" }, fAct);

    const gAct = el("linearGradient", { id: "grad-actor-sphere", x1: "0%", y1: "0%", x2: "0%", y2: "100%" }, defs);
    el("stop", { offset: "0%", "stop-color": "#FAF8FF" }, gAct);
    el("stop", { offset: "55%", "stop-color": "#E5E0FC" }, gAct);
    el("stop", { offset: "100%", "stop-color": "#CBC2F4" }, gAct);

    for (const [key, pal] of Object.entries(PALETTES)) {
      const gg = el("linearGradient", { id: `grad-grp-${key}`, x1: "0%", y1: "0%", x2: "0%", y2: "100%" }, defs);
      el("stop", { offset: "0%", "stop-color": pal.groupTop }, gg);
      el("stop", { offset: "100%", "stop-color": pal.groupBot }, gg);
      const gc = el("linearGradient", { id: `grad-card-${key}`, x1: "0%", y1: "0%", x2: "0%", y2: "100%" }, defs);
      el("stop", { offset: "0%", "stop-color": pal.cardTop }, gc);
      el("stop", { offset: "55%", "stop-color": pal.cardMid }, gc);
      el("stop", { offset: "100%", "stop-color": pal.cardBot }, gc);
    }

    const marker = el("marker", { id: "arrow-ortho", viewBox: "0 0 10 10", refX: "8.5", refY: "5", markerWidth: "6.5", markerHeight: "6.5", orient: "auto-start-reverse" }, defs);
    el("path", { d: "M 1.5 1.8 L 8.5 5 L 1.5 8.2", fill: "none", stroke: "#887E9E", "stroke-width": "1.7", "stroke-linecap": "round", "stroke-linejoin": "round" }, marker);
  }

  function drawEdgeLabel(layer, x, y, text) {
    if (!text) return;
    const g = el("g", { class: "edge-label-pill" }, layer);
    const estW = Math.max(46, text.length * 6.3 + 14);
    el("rect", { x: (x - estW / 2).toFixed(1), y: (y - 9.5).toFixed(1), width: estW.toFixed(1), height: "19", rx: "5", fill: "#F6F1FD", "fill-opacity": "0.90" }, g);
    const t = el("text", { x: x.toFixed(1), y: (y + 3.5).toFixed(1), "text-anchor": "middle", fill: "#645C79", "font-size": "11.2", "font-weight": "500", "font-family": '"Inter", "Segoe UI", system-ui, sans-serif' }, g);
    t.textContent = text;
  }

  function drawCardBadge(parent, card, badgeObj) {
    if (!badgeObj || !badgeObj.text) return;
    const col = BADGE_COLORS[badgeObj.tone] || BADGE_COLORS.violet;
    const txt = String(badgeObj.text).slice(0, 18);
    const w = Math.max(44, txt.length * 5.7 + 12);
    const bx = card.x + card.w - w - 6;
    const by = card.y - 9;
    el("rect", { x: bx.toFixed(1), y: by.toFixed(1), width: w.toFixed(1), height: "17", rx: "8.5", fill: col.fill, stroke: col.stroke, "stroke-width": "1.1" }, parent);
    const t = el("text", { x: (bx + w / 2).toFixed(1), y: (by + 11.8).toFixed(1), "text-anchor": "middle", fill: col.text, "font-size": "9.3", "font-weight": "800", "font-family": '"Inter", "Segoe UI", sans-serif' }, parent);
    t.textContent = txt;
  }

  function render3DArchitectureSvg(scene, options) {
    const opts = options || {};
    const layout = computeSpatialLayout(scene, opts.positions);
    const badgesByNode = opts.badgesByNode || {};
    const notesByNode = opts.notesByNode || {};
    const activeChainSet = opts.activeChainSet || null; // Set<string> when tracing/blast-radius/QA highlight active

    const svg = el("svg", {
      xmlns: SVG_NS,
      viewBox: `0 0 ${Math.ceil(layout.width)} ${Math.ceil(layout.height)}`,
      width: String(Math.ceil(layout.width)),
      height: String(Math.ceil(layout.height)),
      class: "diagramin-3d-svg"
    });
    buildDefs(svg);

    const groupsLayer = el("g", { class: "layer-groups" }, svg);
    const edgesLayer = el("g", { class: "layer-edges" }, svg);
    const labelsLayer = el("g", { class: "layer-edge-labels" }, svg);
    const cardsLayer = el("g", { class: "layer-cards" }, svg);
    const actorsLayer = el("g", { class: "layer-actors" }, svg);

    // 1. Pastel 3D Domain Trays
    layout.groups.forEach((g) => {
      const pal = PALETTES[g.palette] || PALETTES.periwinkle;
      const gg = el("g", { class: "domain-tray" }, groupsLayer);
      el("rect", {
        x: g.x.toFixed(1), y: g.y.toFixed(1), width: g.w.toFixed(1), height: g.h.toFixed(1),
        rx: "16", fill: `url(#grad-grp-${g.palette in PALETTES ? g.palette : "periwinkle"})`,
        stroke: pal.groupBorder, "stroke-width": "1.4", filter: "url(#fx-group-3d)"
      }, gg);
      el("rect", {
        x: (g.x + 1.2).toFixed(1), y: (g.y + 1.2).toFixed(1), width: (g.w - 2.4).toFixed(1), height: (g.h - 2.4).toFixed(1),
        rx: "15", fill: "none", stroke: "rgba(255, 255, 255, 0.55)", "stroke-width": "1"
      }, gg);
      const title = el("text", {
        x: (g.x + g.w / 2).toFixed(1), y: (g.y + 21).toFixed(1), "text-anchor": "middle",
        fill: pal.groupTitle, "font-size": "11", "font-weight": "700", "letter-spacing": "0.09em",
        "font-family": '"Inter", "Segoe UI", system-ui, sans-serif'
      }, gg);
      title.textContent = (g.title || "").toUpperCase();
    });

    // 2. Port allocation
    const outEdgesByCard = {}, inEdgesByCard = {};
    const allCardEdges = scene.edges || [];
    allCardEdges.forEach((e) => {
      const sc = layout.cardBoxes[e.source], tc = layout.cardBoxes[e.target];
      if (!sc || !tc) return;
      (outEdgesByCard[e.source] = outEdgesByCard[e.source] || []).push(e);
      (inEdgesByCard[e.target] = inEdgesByCard[e.target] || []).push(e);
    });
    Object.values(outEdgesByCard).forEach((list) => list.sort((a, b) => layout.cardBoxes[a.target].cx - layout.cardBoxes[b.target].cx));
    Object.values(inEdgesByCard).forEach((list) => list.sort((a, b) => layout.cardBoxes[a.source].cx - layout.cardBoxes[b.source].cx));

    const portX = (card, list, edge) => {
      if (!list || list.length <= 1) return card.cx;
      const idx = list.indexOf(edge);
      const step = Math.min(18, (card.w - 44) / Math.max(1, list.length - 1));
      const span = (list.length - 1) * step;
      return card.cx - span / 2 + idx * step;
    };

    // 3. Actor -> Entry Connectors
    const actorById = {};
    layout.actors.forEach((a) => { actorById[a.id] = a; });
    (scene.actor_edges || []).forEach((ae, idx) => {
      const act = actorById[ae.source], dst = layout.cardBoxes[ae.target];
      if (!act || !dst) return;
      const x1 = act.cx, y1 = act.cy + act.r, x2 = dst.cx, y2 = dst.y - 2;
      const midY = (y1 + y2) / 2 + (idx % 2 === 0 ? -4 : 4);
      const pts = Math.abs(x1 - x2) < 4 ? [[x1, y1], [x1, y2]] : [[x1, y1], [x1, midY], [x2, midY], [x2, y2]];
      el("path", { d: roundedOrthogonalPath(pts, 9), fill: "none", stroke: "#887E9E", "stroke-width": "1.55", "marker-end": "url(#arrow-ortho)" }, edgesLayer);
      const dstGrp = layout.groupById[dst.groupId];
      const maxLabelY = dstGrp ? dstGrp.y - 14 : y2 - 16;
      const rawLabelY = (y1 + midY) / 2 + (idx % 2 === 0 ? -3 : 7);
      drawEdgeLabel(labelsLayer, (x1 + x2) / 2, Math.min(maxLabelY, rawLabelY), ae.label);
    });

    // 4. Card -> Card Orthogonal Connectors
    let c1Lane = 0, c2Lane = 0, leftFlankIdx = 0, rightFlankIdx = 0;
    allCardEdges.forEach((e) => {
      const sc = layout.cardBoxes[e.source], tc = layout.cardBoxes[e.target];
      if (!sc || !tc) return;
      const x1 = portX(sc, outEdgesByCard[e.source], e);
      const x2 = portX(tc, inEdgesByCard[e.target], e);
      const sameGroup = sc.groupId === tc.groupId;
      let pts, lblX, lblY;

      if (sameGroup && tc.y > sc.y) {
        const y1 = sc.y + sc.h, y2 = tc.y - 2, ym = (y1 + y2) / 2;
        pts = [[x1, y1], [x1, ym], [x2, ym], [x2, y2]];
        lblX = (x1 + x2) / 2; lblY = ym;
      } else if (sameGroup) {
        const y1 = sc.y + sc.h, y2 = tc.y + tc.h, ym = Math.max(y1, y2) + 14;
        pts = [[x1, y1], [x1, ym], [x2, ym], [x2, y2 + 2]];
        lblX = (x1 + x2) / 2; lblY = ym;
      } else if (sc.groupTier === 1 && tc.groupTier >= 3 && layout.t2Obstacle) {
        const goLeft = tc.cx < layout.centerX;
        const fIdx = goLeft ? leftFlankIdx : rightFlankIdx;
        const y1 = sc.y + sc.h, y2 = tc.y - 2;
        const flankX = goLeft ? layout.t2Obstacle.left - 38 - fIdx * 28 : layout.t2Obstacle.right + 38 + fIdx * 28;
        const upperTurnY = layout.corridor1Top + 15 + fIdx * 12;
        const lowerTurnY = layout.corridor2Top + 20 + fIdx * 13;
        if (goLeft) leftFlankIdx += 1; else rightFlankIdx += 1;
        pts = [[x1, y1], [x1, upperTurnY], [flankX, upperTurnY], [flankX, lowerTurnY], [x2, lowerTurnY], [x2, y2]];
        lblX = flankX; lblY = layout.t2Obstacle.top + 22 + fIdx * 34;
      } else if (tc.y >= sc.y + sc.h) {
        const y1 = sc.y + sc.h, y2 = tc.y - 2;
        let laneY = sc.groupTier === 1 ? (layout.corridor1Top + 24 + (c1Lane++ % 4) * 13) : (layout.corridor2Top + 22 + (c2Lane++ % 5) * 13);
        laneY = Math.min(y2 - 14, Math.max(y1 + 14, laneY));
        pts = [[x1, y1], [x1, laneY], [x2, laneY], [x2, y2]];
        lblX = Math.abs(x2 - x1) > 70 ? (x1 + x2) / 2 : x2;
        lblY = laneY + (Math.abs(x2 - x1) > 70 ? 0 : 13);
      } else {
        const y1 = sc.y + sc.h, y2 = tc.y - 2;
        const laneY = Math.max(layout.corridor2Top + 30, y1 + 18);
        pts = [[x1, y1], [x1, laneY], [x2, laneY], [x2, y2]];
        lblX = (x1 + x2) / 2; lblY = laneY;
      }

      const isEdgeDimmed = activeChainSet && !(activeChainSet.has(e.source) && activeChainSet.has(e.target));
      const pathAttrs = {
        d: roundedOrthogonalPath(pts, 9), fill: "none",
        stroke: activeChainSet && !isEdgeDimmed ? "#7C3AED" : "#887E9E",
        "stroke-width": activeChainSet && !isEdgeDimmed ? "2.3" : "1.55",
        "stroke-opacity": isEdgeDimmed ? "0.22" : "1",
        "marker-end": "url(#arrow-ortho)"
      };
      if (e.dashed) pathAttrs["stroke-dasharray"] = "4.5 4.5";
      el("path", pathAttrs, edgesLayer);
      if (!isEdgeDimmed) drawEdgeLabel(labelsLayer, lblX, lblY, e.label);
    });

    // 5. 3D Actor Spheres
    layout.actors.forEach((act) => {
      const ga = el("g", { class: "actor-sphere" }, actorsLayer);
      el("circle", { cx: act.cx.toFixed(1), cy: (act.cy + 2).toFixed(1), r: String(act.r), fill: "#B3A8E6", filter: "url(#fx-actor-3d)" }, ga);
      el("circle", { cx: act.cx.toFixed(1), cy: act.cy.toFixed(1), r: String(act.r), fill: "url(#grad-actor-sphere)", stroke: "#B6ACE8", "stroke-width": "1.5" }, ga);
      el("circle", { cx: act.cx.toFixed(1), cy: (act.cy - 0.8).toFixed(1), r: String(act.r - 1.6), fill: "none", stroke: "rgba(255,255,255,0.75)", "stroke-width": "1.1" }, ga);
      const t = el("text", { x: act.cx.toFixed(1), y: (act.cy + 4).toFixed(1), "text-anchor": "middle", fill: "#221E33", "font-size": "11.8", "font-weight": "700", "font-family": '"Inter", "Segoe UI", system-ui, sans-serif' }, ga);
      t.textContent = act.label;
    });

    // 6. Tactile 3D Component Cards
    Object.values(layout.cardBoxes).forEach((card) => {
      const palKey = card.palette in PALETTES ? card.palette : "periwinkle";
      const pal = PALETTES[palKey];
      const dimmed = activeChainSet && !activeChainSet.has(card.id);
      const gc = el("g", {
        class: "node clickable-node card-3d",
        "data-node-id": card.id,
        "data-cx": card.cx.toFixed(1),
        "data-cy": card.cy.toFixed(1),
        tabindex: "0",
        role: "button",
        opacity: dimmed ? "0.26" : "1",
        "aria-label": `${card.title} (${card.path})`
      }, cardsLayer);

      const noteTxt = notesByNode[card.id];
      const tooltip = el("title", {}, gc);
      tooltip.textContent = `${card.title} — ${card.path}` + (noteTxt ? `\nNote: ${noteTxt}` : "\nClick to inspect · Double-click to drill inside");

      el("rect", { class: "card-lip", x: card.x.toFixed(1), y: (card.y + 3.2).toFixed(1), width: card.w.toFixed(1), height: card.h.toFixed(1), rx: "11", fill: pal.cardLip, filter: "url(#fx-card-3d)" }, gc);
      el("rect", {
        class: "card-face", x: card.x.toFixed(1), y: card.y.toFixed(1), width: card.w.toFixed(1), height: card.h.toFixed(1),
        rx: "11", fill: `url(#grad-card-${palKey})`,
        stroke: activeChainSet && activeChainSet.has(card.id) ? "#7C3AED" : pal.cardBorder,
        "stroke-width": activeChainSet && activeChainSet.has(card.id) ? "2.3" : "1.25"
      }, gc);
      el("rect", { x: (card.x + 1.2).toFixed(1), y: (card.y + 1.2).toFixed(1), width: (card.w - 2.4).toFixed(1), height: (card.h - 3.2).toFixed(1), rx: "10", fill: "none", stroke: "#FFFFFF", "stroke-opacity": "0.88", "stroke-width": "1.2" }, gc);

      const titleText = (card.title || "").length > 24 ? card.title.slice(0, 23) + "…" : card.title;
      const t1 = el("text", { x: (card.x + 14).toFixed(1), y: (card.y + 24).toFixed(1), fill: "#1F1B2E", "font-size": "12.6", "font-weight": "700", "font-family": '"Inter", "Segoe UI", system-ui, sans-serif' }, gc);
      t1.textContent = titleText;

      const subRaw = card.display_path || card.path || "";
      const subText = subRaw.length > 25 ? subRaw.slice(0, 23) + "…" : subRaw;
      const t2 = el("text", { x: (card.x + 14).toFixed(1), y: (card.y + 42).toFixed(1), fill: "#655E7A", "font-size": "11.3", "font-family": '"JetBrains Mono", "Consolas", monospace' }, gc);
      t2.textContent = subText;

      if (badgesByNode[card.id]) {
        drawCardBadge(gc, card, badgesByNode[card.id]);
      } else if (noteTxt) {
        drawCardBadge(gc, card, { text: "NOTE", tone: "amber" });
      }

      if (opts.arrangeMode && typeof opts.onCardDragEnd === "function") {
        gc.style.cursor = "move";
        gc.addEventListener("mousedown", (ev) => {
          if (ev.button !== 0) return;
          ev.stopPropagation();
          const startClientX = ev.clientX, startClientY = ev.clientY;
          const zoom = opts.getZoom ? opts.getZoom() : 1.0;
          const origOff = (opts.positions && opts.positions[card.id]) || { dx: 0, dy: 0 };
          let moved = false;
          const onMove = (me) => {
            const ddx = (me.clientX - startClientX) / zoom;
            const ddy = (me.clientY - startClientY) / zoom;
            if (Math.hypot(ddx, ddy) > 3) moved = true;
            gc.setAttribute("transform", `translate(${ddx.toFixed(1)}, ${ddy.toFixed(1)})`);
          };
          const onUp = (ue) => {
            window.removeEventListener("mousemove", onMove);
            window.removeEventListener("mouseup", onUp);
            if (moved) {
              const ddx = (ue.clientX - startClientX) / zoom;
              const ddy = (ue.clientY - startClientY) / zoom;
              opts.onCardDragEnd(card.id, Math.round((origOff.dx || 0) + ddx), Math.round((origOff.dy || 0) + ddy));
            } else if (typeof opts.onNodeClick === "function") {
              opts.onNodeClick(card.id);
            }
          };
          window.addEventListener("mousemove", onMove);
          window.addEventListener("mouseup", onUp);
        });
      } else {
        if (typeof opts.onNodeClick === "function") {
          gc.addEventListener("click", (ev) => { ev.stopPropagation(); opts.onNodeClick(card.id); });
        }
        if (typeof opts.onNodeDblClick === "function") {
          gc.addEventListener("dblclick", (ev) => { ev.stopPropagation(); opts.onNodeDblClick(card.id); });
        }
      }
    });

    return { svg, layout };
  }

  window.Diagram3DRenderer = { render3DArchitectureSvg };
})();
