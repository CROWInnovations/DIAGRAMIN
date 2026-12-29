/* DIAGRAMIN 3D Pastel Tactile Architecture SVG Renderer (GitDiagram Aesthetic)
 *
 * Renders 3D shaded actor spheres, pastel rounded domain trays (OPERATIONS,
 * ENFORCEMENT, POLICY DATA, MONITORING), 3D beveled white-to-pastel component
 * cards with bottom extrusion lips & soft drop shadows, and obstacle-aware
 * orthogonal Manhattan connectors with rounded 9px 90-degree corners.
 */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const PALETTES = {
    rose: {
      groupTop: "#F8E1E5",
      groupBot: "#F3D3D9",
      groupBorder: "#E5B7C0",
      groupTitle: "#825760",
      cardTop: "#FFFFFF",
      cardMid: "#FFFDFE",
      cardBot: "#F6E2E6",
      cardBorder: "#E2BAC2",
      cardLip: "#D4ABB4"
    },
    sand: {
      groupTop: "#F6E9DC",
      groupBot: "#EFE0CF",
      groupBorder: "#DEC6AC",
      groupTitle: "#77634C",
      cardTop: "#FFFFFF",
      cardMid: "#FFFEFC",
      cardBot: "#F6EBE0",
      cardBorder: "#DFC9B1",
      cardLip: "#CFB69B"
    },
    periwinkle: {
      groupTop: "#E1E8FC",
      groupBot: "#D5DFFA",
      groupBorder: "#B7C7EF",
      groupTitle: "#526391",
      cardTop: "#FFFFFF",
      cardMid: "#FCFDFE",
      cardBot: "#E7EEFC",
      cardBorder: "#BAC8EE",
      cardLip: "#A7B9E6"
    },
    mint: {
      groupTop: "#DDF2E6",
      groupBot: "#D1ECDD",
      groupBorder: "#AFDAC2",
      groupTitle: "#4B765E",
      cardTop: "#FFFFFF",
      cardMid: "#FCFFFD",
      cardBot: "#E5F5EC",
      cardBorder: "#B3DDC5",
      cardLip: "#9ECDB3"
    },
    lilac: {
      groupTop: "#ECE2FC",
      groupBot: "#E1D3FA",
      groupBorder: "#C6B2EC",
      groupTitle: "#65508F",
      cardTop: "#FFFFFF",
      cardMid: "#FDFCFF",
      cardBot: "#EFE7FC",
      cardBorder: "#C8B6EC",
      cardLip: "#B6A1E2"
    },
    aqua: {
      groupTop: "#DCF1F6",
      groupBot: "#CFEAF1",
      groupBorder: "#ADD6E2",
      groupTitle: "#4A7583",
      cardTop: "#FFFFFF",
      cardMid: "#FCFEFF",
      cardBot: "#E4F4F8",
      cardBorder: "#B1D8E4",
      cardLip: "#9CC8D6"
    }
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
    // Collapse consecutive duplicate points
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
      const p0 = clean[i - 1];
      const p1 = clean[i];
      const p2 = clean[i + 1];
      const dx1 = p1[0] - p0[0];
      const dy1 = p1[1] - p0[1];
      const len1 = Math.hypot(dx1, dy1);
      const dx2 = p2[0] - p1[0];
      const dy2 = p2[1] - p1[1];
      const len2 = Math.hypot(dx2, dy2);
      const r = Math.min(radius, len1 * 0.45, len2 * 0.45);
      if (r < 1.0) {
        d += ` L ${p1[0].toFixed(1)} ${p1[1].toFixed(1)}`;
        continue;
      }
      const inX = p1[0] - (dx1 / len1) * r;
      const inY = p1[1] - (dy1 / len1) * r;
      const outX = p1[0] + (dx2 / len2) * r;
      const outY = p1[1] + (dy2 / len2) * r;
      d += ` L ${inX.toFixed(1)} ${inY.toFixed(1)} Q ${p1[0].toFixed(1)} ${p1[1].toFixed(1)} ${outX.toFixed(1)} ${outY.toFixed(1)}`;
    }
    const last = clean[clean.length - 1];
    d += ` L ${last[0].toFixed(1)} ${last[1].toFixed(1)}`;
    return d;
  }

  function layoutGroupInternal(group) {
    const CARD_W = 192;
    const CARD_H = 56;
    const PAD_X = 22;
    const PAD_TOP = 38;
    const PAD_BOT = 22;
    const GAP_X = 18;
    const GAP_Y = 44;

    const cards = group.cards || [];
    const n = cards.length;
    let rows = [];
    if (n <= 2) {
      rows = [cards];
    } else if (n === 3) {
      rows = [cards.slice(0, 2), cards.slice(2, 3)];
    } else {
      rows = [cards.slice(0, 3), cards.slice(3)];
    }

    const maxCols = Math.max(...rows.map((r) => r.length), 1);
    const groupW = PAD_X * 2 + maxCols * CARD_W + (maxCols - 1) * GAP_X;
    const groupH = PAD_TOP + rows.length * CARD_H + (rows.length - 1) * GAP_Y + PAD_BOT;

    const relCards = [];
    rows.forEach((rowCards, rIdx) => {
      const rowW = rowCards.length * CARD_W + (rowCards.length - 1) * GAP_X;
      const startX = (groupW - rowW) / 2;
      const y = PAD_TOP + rIdx * (CARD_H + GAP_Y);
      rowCards.forEach((c, cIdx) => {
        relCards.push({
          ...c,
          relX: startX + cIdx * (CARD_W + GAP_X),
          relY: y,
          w: CARD_W,
          h: CARD_H,
          rowInGroup: rIdx
        });
      });
    });

    return {
      ...group,
      w: groupW,
      h: groupH,
      relCards
    };
  }

  function computeSpatialLayout(scene) {
    const rawGroups = (scene.groups || []).map(layoutGroupInternal);
    const tier1 = rawGroups.filter((g) => g.tier === 1);
    const tier2 = rawGroups.filter((g) => g.tier === 2);
    const tier3 = rawGroups.filter((g) => g.tier >= 3);

    const TIER_GAP_1_2 = 84;
    const TIER_GAP_2_3 = 96;
    const SIDE_GAP_T3 = 110;

    const t1W = tier1.reduce((acc, g) => acc + g.w, 0) + Math.max(0, tier1.length - 1) * 48;
    const t2W = tier2.reduce((acc, g) => acc + g.w, 0) + Math.max(0, tier2.length - 1) * 48;
    const t3W = tier3.reduce((acc, g) => acc + g.w, 0) + Math.max(0, tier3.length - 1) * SIDE_GAP_T3;

    // Extra side margin for clean flank routing lanes around Tier 2
    const canvasW = Math.max(1060, Math.max(t1W, t2W + 260, t3W) + 140);
    const centerX = canvasW / 2;

    let cursorY = 34;
    const actors = (scene.actors || []).map((a, idx, arr) => {
      const spacing = 136;
      const totalSpan = (arr.length - 1) * spacing;
      const cx = centerX - totalSpan / 2 + idx * spacing;
      return { ...a, cx, cy: cursorY + 40, r: 40 };
    });

    if (actors.length > 0) {
      cursorY += 80 + 66;
    }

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
          const absCard = {
            ...rc,
            groupId: g.id,
            groupTier: g.tier,
            palette: g.palette,
            x: gx + rc.relX,
            y: cursorY + rc.relY,
            cx: gx + rc.relX + rc.w / 2,
            cy: cursorY + rc.relY + rc.h / 2
          };
          cardBoxes[rc.id] = absCard;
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

    // Tier 2 bounding obstacle for flank routing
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
      width: canvasW,
      height: Math.max(560, canvasH),
      centerX,
      actors,
      groups: placedGroups,
      cardBoxes,
      groupById,
      corridor1Top,
      corridor2Top,
      t2Obstacle
    };
  }

  function buildDefs(svg) {
    const defs = el("defs", {}, svg);

    // Tactile 3D Card Drop Shadow
    const fCard = el("filter", { id: "fx-card-3d", x: "-12%", y: "-12%", width: "124%", height: "134%" }, defs);
    el("feDropShadow", { dx: "0", dy: "4", stdDeviation: "4", "flood-color": "#443468", "flood-opacity": "0.14" }, fCard);

    // Soft Domain Container Ambient Shadow
    const fGrp = el("filter", { id: "fx-group-3d", x: "-8%", y: "-8%", width: "116%", height: "120%" }, defs);
    el("feDropShadow", { dx: "0", dy: "3", stdDeviation: "5.5", "flood-color": "#513E7A", "flood-opacity": "0.08" }, fGrp);

    // 3D Actor Sphere Drop Shadow & Spherical Gradient
    const fAct = el("filter", { id: "fx-actor-3d", x: "-20%", y: "-20%", width: "140%", height: "145%" }, defs);
    el("feDropShadow", { dx: "0", dy: "4", stdDeviation: "4", "flood-color": "#4A3A75", "flood-opacity": "0.17" }, fAct);

    const gAct = el("linearGradient", { id: "grad-actor-sphere", x1: "0%", y1: "0%", x2: "0%", y2: "100%" }, defs);
    el("stop", { offset: "0%", "stop-color": "#FAF8FF" }, gAct);
    el("stop", { offset: "55%", "stop-color": "#E5E0FC" }, gAct);
    el("stop", { offset: "100%", "stop-color": "#CBC2F4" }, gAct);

    // Domain Container & 3D Card Gradients
    for (const [key, pal] of Object.entries(PALETTES)) {
      const gg = el("linearGradient", { id: `grad-grp-${key}`, x1: "0%", y1: "0%", x2: "0%", y2: "100%" }, defs);
      el("stop", { offset: "0%", "stop-color": pal.groupTop }, gg);
      el("stop", { offset: "100%", "stop-color": pal.groupBot }, gg);

      const gc = el("linearGradient", { id: `grad-card-${key}`, x1: "0%", y1: "0%", x2: "0%", y2: "100%" }, defs);
      el("stop", { offset: "0%", "stop-color": pal.cardTop }, gc);
      el("stop", { offset: "55%", "stop-color": pal.cardMid }, gc);
      el("stop", { offset: "100%", "stop-color": pal.cardBot }, gc);
    }

    // Crisp Rounded Arrowhead Marker
    const marker = el(
      "marker",
      {
        id: "arrow-ortho",
        viewBox: "0 0 10 10",
        refX: "8.5",
        refY: "5",
        markerWidth: "6.5",
        markerHeight: "6.5",
        orient: "auto-start-reverse"
      },
      defs
    );
    el(
      "path",
      {
        d: "M 1.5 1.8 L 8.5 5 L 1.5 8.2",
        fill: "none",
        stroke: "#887E9E",
        "stroke-width": "1.7",
        "stroke-linecap": "round",
        "stroke-linejoin": "round"
      },
      marker
    );
  }

  function drawEdgeLabel(layer, x, y, text) {
    if (!text) return;
    const g = el("g", { class: "edge-label-pill" }, layer);
    const estW = Math.max(46, text.length * 6.3 + 14);
    el(
      "rect",
      {
        x: (x - estW / 2).toFixed(1),
        y: (y - 9.5).toFixed(1),
        width: estW.toFixed(1),
        height: "19",
        rx: "5",
        fill: "#F6F1FD",
        "fill-opacity": "0.90"
      },
      g
    );
    const t = el(
      "text",
      {
        x: x.toFixed(1),
        y: (y + 3.5).toFixed(1),
        "text-anchor": "middle",
        fill: "#645C79",
        "font-size": "11.2",
        "font-weight": "500",
        "font-family": '"Inter", "Segoe UI", system-ui, sans-serif'
      },
      g
    );
    t.textContent = text;
  }

  function render3DArchitectureSvg(scene, options) {
    const opts = options || {};
    const layout = computeSpatialLayout(scene);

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

    // 1. Render Pastel 3D Domain Trays
    layout.groups.forEach((g) => {
      const pal = PALETTES[g.palette] || PALETTES.periwinkle;
      const gg = el("g", { class: "domain-tray" }, groupsLayer);
      el(
        "rect",
        {
          x: g.x.toFixed(1),
          y: g.y.toFixed(1),
          width: g.w.toFixed(1),
          height: g.h.toFixed(1),
          rx: "16",
          fill: `url(#grad-grp-${g.palette in PALETTES ? g.palette : "periwinkle"})`,
          stroke: pal.groupBorder,
          "stroke-width": "1.4",
          filter: "url(#fx-group-3d)"
        },
        gg
      );
      // Subtle top inner white rim for 3D depth
      el(
        "rect",
        {
          x: (g.x + 1.2).toFixed(1),
          y: (g.y + 1.2).toFixed(1),
          width: (g.w - 2.4).toFixed(1),
          height: (g.h - 2.4).toFixed(1),
          rx: "15",
          fill: "none",
          stroke: "rgba(255, 255, 255, 0.55)",
          "stroke-width": "1"
        },
        gg
      );
      const title = el(
        "text",
        {
          x: (g.x + g.w / 2).toFixed(1),
          y: (g.y + 21).toFixed(1),
          "text-anchor": "middle",
          fill: pal.groupTitle,
          "font-size": "11",
          "font-weight": "700",
          "letter-spacing": "0.09em",
          "font-family": '"Inter", "Segoe UI", system-ui, sans-serif'
        },
        gg
      );
      title.textContent = (g.title || "").toUpperCase();
    });

    // 2. Assign non-overlapping bottom/top port offsets per card
    const outEdgesByCard = {};
    const inEdgesByCard = {};
    const allCardEdges = scene.edges || [];
    allCardEdges.forEach((e) => {
      const sc = layout.cardBoxes[e.source];
      const tc = layout.cardBoxes[e.target];
      if (!sc || !tc) return;
      (outEdgesByCard[e.source] = outEdgesByCard[e.source] || []).push(e);
      (inEdgesByCard[e.target] = inEdgesByCard[e.target] || []).push(e);
    });
    // Sort outgoing ports left-to-right by target X so parallel lines never twist!
    Object.entries(outEdgesByCard).forEach(([cid, list]) => {
      list.sort((a, b) => layout.cardBoxes[a.target].cx - layout.cardBoxes[b.target].cx);
    });
    Object.entries(inEdgesByCard).forEach(([cid, list]) => {
      list.sort((a, b) => layout.cardBoxes[a.source].cx - layout.cardBoxes[b.source].cx);
    });

    const portX = (card, list, edge) => {
      if (!list || list.length <= 1) return card.cx;
      const idx = list.indexOf(edge);
      const step = Math.min(18, (card.w - 44) / Math.max(1, list.length - 1));
      const span = (list.length - 1) * step;
      return card.cx - span / 2 + idx * step;
    };

    // 3. Render Actor -> Entry Orthogonal Connectors
    const actorById = {};
    layout.actors.forEach((a) => {
      actorById[a.id] = a;
    });

    (scene.actor_edges || []).forEach((ae, idx) => {
      const act = actorById[ae.source];
      const dst = layout.cardBoxes[ae.target];
      if (!act || !dst) return;
      const x1 = act.cx;
      const y1 = act.cy + act.r;
      const x2 = dst.cx;
      const y2 = dst.y - 2;
      const midY = (y1 + y2) / 2 + (idx % 2 === 0 ? -4 : 4);
      const pts = Math.abs(x1 - x2) < 4
        ? [[x1, y1], [x1, y2]]
        : [[x1, y1], [x1, midY], [x2, midY], [x2, y2]];
      el(
        "path",
        {
          d: roundedOrthogonalPath(pts, 9),
          fill: "none",
          stroke: "#887E9E",
          "stroke-width": "1.55",
          "marker-end": "url(#arrow-ortho)"
        },
        edgesLayer
      );
      const dstGrp = layout.groupById[dst.groupId];
      const maxLabelY = dstGrp ? dstGrp.y - 14 : y2 - 16;
      const rawLabelY = (y1 + midY) / 2 + (idx % 2 === 0 ? -3 : 7);
      drawEdgeLabel(labelsLayer, (x1 + x2) / 2, Math.min(maxLabelY, rawLabelY), ae.label);
    });

    // 4. Render Card -> Card Orthogonal Rounded-Corner Connectors (with Flank Obstacle Routing!)
    let c1Lane = 0;
    let c2Lane = 0;
    let leftFlankIdx = 0;
    let rightFlankIdx = 0;

    allCardEdges.forEach((e) => {
      const sc = layout.cardBoxes[e.source];
      const tc = layout.cardBoxes[e.target];
      if (!sc || !tc) return;

      const x1 = portX(sc, outEdgesByCard[e.source], e);
      const x2 = portX(tc, inEdgesByCard[e.target], e);
      const sameGroup = sc.groupId === tc.groupId;

      let pts;
      let lblX;
      let lblY;

      if (sameGroup && tc.y > sc.y) {
        // Intra-group vertical/stepped drop between Row 0 and Row 1 inside the same pastel tray
        const y1 = sc.y + sc.h;
        const y2 = tc.y - 2;
        const ym = (y1 + y2) / 2;
        pts = [[x1, y1], [x1, ym], [x2, ym], [x2, y2]];
        lblX = (x1 + x2) / 2;
        lblY = ym;
      } else if (sameGroup) {
        // Intra-group sibling horizontal/arch link
        const y1 = sc.y + sc.h;
        const y2 = tc.y + tc.h;
        const ym = Math.max(y1, y2) + 14;
        pts = [[x1, y1], [x1, ym], [x2, ym], [x2, y2 + 2]];
        lblX = (x1 + x2) / 2;
        lblY = ym;
      } else if (sc.groupTier === 1 && tc.groupTier >= 3 && layout.t2Obstacle) {
        // Flank routing around Tier 2 obstacle (left gutter for left Tier-3, right gutter for right Tier-3!)
        const goLeft = tc.cx < layout.centerX;
        const fIdx = goLeft ? leftFlankIdx : rightFlankIdx;
        const y1 = sc.y + sc.h;
        const y2 = tc.y - 2;
        const flankX = goLeft
          ? layout.t2Obstacle.left - 38 - fIdx * 28
          : layout.t2Obstacle.right + 38 + fIdx * 28;
        const upperTurnY = layout.corridor1Top + 15 + fIdx * 12;
        const lowerTurnY = layout.corridor2Top + 20 + fIdx * 13;
        if (goLeft) leftFlankIdx += 1;
        else rightFlankIdx += 1;

        pts = [
          [x1, y1],
          [x1, upperTurnY],
          [flankX, upperTurnY],
          [flankX, lowerTurnY],
          [x2, lowerTurnY],
          [x2, y2]
        ];
        const midSpanStart = layout.t2Obstacle.top + 22;
        lblX = flankX;
        lblY = midSpanStart + fIdx * 34;
      } else if (tc.y >= sc.y + sc.h) {
        // Standard downward inter-tier bus lane
        const y1 = sc.y + sc.h;
        const y2 = tc.y - 2;
        let laneY;
        if (sc.groupTier === 1) {
          laneY = layout.corridor1Top + 24 + (c1Lane % 4) * 13;
          c1Lane += 1;
        } else {
          laneY = layout.corridor2Top + 22 + (c2Lane % 5) * 13;
          c2Lane += 1;
        }
        laneY = Math.min(y2 - 14, Math.max(y1 + 14, laneY));
        pts = [[x1, y1], [x1, laneY], [x2, laneY], [x2, y2]];
        lblX = Math.abs(x2 - x1) > 70 ? (x1 + x2) / 2 : x2;
        lblY = laneY + (Math.abs(x2 - x1) > 70 ? 0 : 13);
      } else {
        // Upward feedback link (e.g., ENFORCEMENT reports traffic -> MONITORING or vice-versa)
        const y1 = sc.y + sc.h;
        const y2 = tc.y - 2;
        const laneY = Math.max(layout.corridor2Top + 30, y1 + 18);
        pts = [[x1, y1], [x1, laneY], [x2, laneY], [x2, y2]];
        lblX = (x1 + x2) / 2;
        lblY = laneY;
      }

      const pathAttrs = {
        d: roundedOrthogonalPath(pts, 9),
        fill: "none",
        stroke: "#887E9E",
        "stroke-width": "1.55",
        "marker-end": "url(#arrow-ortho)"
      };
      if (e.dashed) {
        pathAttrs["stroke-dasharray"] = "4.5 4.5";
      }
      el("path", pathAttrs, edgesLayer);
      drawEdgeLabel(labelsLayer, lblX, lblY, e.label);
    });

    // 5. Render 3D Shaded Actor Spheres
    layout.actors.forEach((act) => {
      const ga = el("g", { class: "actor-sphere" }, actorsLayer);
      // Extruded bottom subtle rim
      el(
        "circle",
        {
          cx: act.cx.toFixed(1),
          cy: (act.cy + 2).toFixed(1),
          r: String(act.r),
          fill: "#B3A8E6",
          filter: "url(#fx-actor-3d)"
        },
        ga
      );
      el(
        "circle",
        {
          cx: act.cx.toFixed(1),
          cy: act.cy.toFixed(1),
          r: String(act.r),
          fill: "url(#grad-actor-sphere)",
          stroke: "#B6ACE8",
          "stroke-width": "1.5"
        },
        ga
      );
      // Inner specular highlight ring
      el(
        "circle",
        {
          cx: act.cx.toFixed(1),
          cy: (act.cy - 0.8).toFixed(1),
          r: String(act.r - 1.6),
          fill: "none",
          stroke: "rgba(255,255,255,0.75)",
          "stroke-width": "1.1"
        },
        ga
      );
      const t = el(
        "text",
        {
          x: act.cx.toFixed(1),
          y: (act.cy + 4).toFixed(1),
          "text-anchor": "middle",
          fill: "#221E33",
          "font-size": "11.8",
          "font-weight": "700",
          "font-family": '"Inter", "Segoe UI", system-ui, sans-serif'
        },
        ga
      );
      t.textContent = act.label;
    });

    // 6. Render Tactile 3D Beveled Component Cards
    Object.values(layout.cardBoxes).forEach((card) => {
      const palKey = card.palette in PALETTES ? card.palette : "periwinkle";
      const pal = PALETTES[palKey];
      const gc = el(
        "g",
        {
          class: "node clickable-node card-3d",
          "data-node-id": card.id,
          tabindex: "0",
          role: "button",
          "aria-label": `${card.title} (${card.path})`
        },
        cardsLayer
      );

      const tooltip = el("title", {}, gc);
      tooltip.textContent = `${card.title} — ${card.path} (Click to inspect file & dependencies)`;

      // 3D Bottom Extrusion Bevel Lip + Tactile Drop Shadow
      el(
        "rect",
        {
          class: "card-lip",
          x: card.x.toFixed(1),
          y: (card.y + 3.2).toFixed(1),
          width: card.w.toFixed(1),
          height: card.h.toFixed(1),
          rx: "11",
          fill: pal.cardLip,
          filter: "url(#fx-card-3d)"
        },
        gc
      );

      // Main 3D Gradient Card Face
      el(
        "rect",
        {
          class: "card-face",
          x: card.x.toFixed(1),
          y: card.y.toFixed(1),
          width: card.w.toFixed(1),
          height: card.h.toFixed(1),
          rx: "11",
          fill: `url(#grad-card-${palKey})`,
          stroke: pal.cardBorder,
          "stroke-width": "1.25"
        },
        gc
      );

      // Crisp Top Specular Highlight Rim
      el(
        "rect",
        {
          x: (card.x + 1.2).toFixed(1),
          y: (card.y + 1.2).toFixed(1),
          width: (card.w - 2.4).toFixed(1),
          height: (card.h - 3.2).toFixed(1),
          rx: "10",
          fill: "none",
          stroke: "#FFFFFF",
          "stroke-opacity": "0.88",
          "stroke-width": "1.2"
        },
        gc
      );

      // Line 1: Bold Charcoal Human Component Title
      const titleText = (card.title || "").length > 24 ? card.title.slice(0, 23) + "…" : card.title;
      const t1 = el(
        "text",
        {
          x: (card.x + 14).toFixed(1),
          y: (card.y + 24).toFixed(1),
          fill: "#1F1B2E",
          "font-size": "12.6",
          "font-weight": "700",
          "font-family": '"Inter", "Segoe UI", system-ui, sans-serif'
        },
        gc
      );
      t1.textContent = titleText;

      // Line 2: Muted Slate Monospace Filename / Directory Path
      const subRaw = card.display_path || card.path || "";
      const subText = subRaw.length > 25 ? subRaw.slice(0, 23) + "…" : subRaw;
      const t2 = el(
        "text",
        {
          x: (card.x + 14).toFixed(1),
          y: (card.y + 42).toFixed(1),
          fill: "#655E7A",
          "font-size": "11.3",
          "font-family": '"JetBrains Mono", "Consolas", monospace'
        },
        gc
      );
      t2.textContent = subText;

      if (typeof opts.onNodeClick === "function") {
        gc.addEventListener("click", (ev) => {
          ev.stopPropagation();
          opts.onNodeClick(card.id);
        });
        gc.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            opts.onNodeClick(card.id);
          }
        });
      }
    });

    return svg;
  }

  window.Diagram3DRenderer = {
    render3DArchitectureSvg
  };
})();
