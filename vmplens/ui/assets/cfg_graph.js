/* Self-contained offline Sugiyama-style layered DAG Virtual CFG SVG renderer.
 * Zero external CDN dependencies — runs 100% offline/air-gapped.
 */
(function () {
  "use strict";

  const MAX_RENDER_NODES = 80;
  const NODE_W = 270;
  const LAYER_GAP_Y = 74;
  const SIBLING_GAP_X = 42;

  function escSvg(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function stopBadgeColor(stopReason) {
    const r = String(stopReason || "").toLowerCase();
    if (r === "vm_exit") return "#10b981";
    if (r.includes("vjcc") || r.includes("two_way")) return "#38bdf8";
    if (r.includes("loop")) return "#a78bfa";
    if (r.includes("unresolv") || r.includes("error")) return "#ef4444";
    return "#f59e0b";
  }

  function computeLayeredLayout(blocks, edges) {
    const nodes = blocks.slice(0, MAX_RENDER_NODES).map((b, idx) => {
      const preview = (b.folded_statements || []).slice(0, 4);
      const lineCount = Math.max(1, preview.length);
      const h = 58 + lineCount * 17;
      return {
        id: String(b.block_id || "B" + idx),
        raw: b,
        preview,
        w: NODE_W,
        h,
        layer: -1,
        order: idx,
        x: 0,
        y: 0,
      };
    });

    const nodeMap = new Map();
    nodes.forEach((n) => nodeMap.set(n.id, n));

    const outEdges = new Map();
    const inEdges = new Map();
    nodes.forEach((n) => {
      outEdges.set(n.id, []);
      inEdges.set(n.id, []);
    });

    const validEdges = [];
    (edges || []).forEach((e) => {
      const s = String(e.src || "");
      const d = String(e.dst || "");
      if (nodeMap.has(s) && nodeMap.has(d)) {
        outEdges.get(s).push(d);
        inEdges.get(d).push(s);
        validEdges.push(e);
      }
    });

    // BFS layer assignment from B0 (or first node)
    if (nodes.length > 0) {
      const q = [nodes[0].id];
      nodes[0].layer = 0;
      while (q.length > 0) {
        const u = q.shift();
        const uLayer = nodeMap.get(u).layer;
        for (const v of outEdges.get(u) || []) {
          const vn = nodeMap.get(v);
          if (vn.layer === -1) {
            vn.layer = uLayer + 1;
            q.push(v);
          }
        }
      }
    }

    let maxLayer = 0;
    nodes.forEach((n) => {
      if (n.layer < 0) {
        maxLayer += 1;
        n.layer = maxLayer;
      } else if (n.layer > maxLayer) {
        maxLayer = n.layer;
      }
    });

    const layers = [];
    for (let l = 0; l <= maxLayer; l++) layers.push([]);
    nodes.forEach((n) => layers[n.layer].push(n));

    // Simple barycenter sweep to untangle branches
    for (let l = 1; l <= maxLayer; l++) {
      layers[l].forEach((n, idx) => {
        const preds = (inEdges.get(n.id) || [])
          .map((pid) => nodeMap.get(pid))
          .filter((pn) => pn && pn.layer < l);
        if (preds.length > 0) {
          const avg = preds.reduce((acc, p) => acc + p.order, 0) / preds.length;
          n.bary = avg;
        } else {
          n.bary = idx;
        }
      });
      layers[l].sort((a, b) => a.bary - b.bary);
      layers[l].forEach((n, idx) => {
        n.order = idx;
      });
    }

    let curY = 36;
    let maxRowWidth = NODE_W + 80;
    for (let l = 0; l <= maxLayer; l++) {
      const row = layers[l];
      if (row.length === 0) continue;
      const rowW = row.length * NODE_W + (row.length - 1) * SIBLING_GAP_X;
      if (rowW + 80 > maxRowWidth) maxRowWidth = rowW + 80;
      row._rowW = rowW;
      row._y = curY;
      const tallest = Math.max(...row.map((n) => n.h));
      curY += tallest + LAYER_GAP_Y;
    }

    for (let l = 0; l <= maxLayer; l++) {
      const row = layers[l];
      if (row.length === 0) continue;
      let startX = (maxRowWidth - row._rowW) / 2;
      row.forEach((n) => {
        n.x = Math.round(startX);
        n.y = Math.round(row._y);
        startX += NODE_W + SIBLING_GAP_X;
      });
    }

    return {
      nodes,
      nodeMap,
      edges: validEdges,
      width: Math.max(640, maxRowWidth),
      height: Math.max(420, curY + 30),
      truncated: blocks.length > MAX_RENDER_NODES,
    };
  }

  function mountCfgGraph(hostEl, cfgData, onSelectBlock) {
    hostEl.innerHTML = "";
    const blocks = (cfgData && cfgData.virtual_blocks) || [];
    const edges = (cfgData && cfgData.virtual_edges) || [];

    if (!blocks.length) {
      hostEl.innerHTML =
        '<div class="empty-placeholder" style="margin:30px;">No virtual basic blocks returned for this target.</div>';
      return null;
    }

    const layout = computeLayeredLayout(blocks, edges);
    let scale = 1.0;
    let panX = 20;
    let panY = 16;
    let selectedId = layout.nodes[0].id;

    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("width", "100%");
    svg.setAttribute("height", "100%");
    svg.style.display = "block";

    let edgeSvg = "";
    layout.edges.forEach((e) => {
      const src = layout.nodeMap.get(String(e.src));
      const dst = layout.nodeMap.get(String(e.dst));
      if (!src || !dst) return;

      const kind = String(e.kind || "");
      const isBr0 = kind.includes("_0") || kind.includes("true");
      const isBr1 = kind.includes("_1") || kind.includes("false");
      const isBack = dst.y <= src.y;

      let stroke = "#64748b";
      let marker = "arrow-gray";
      if (isBack) {
        stroke = "#a78bfa";
        marker = "arrow-violet";
      } else if (isBr0) {
        stroke = "#10b981";
        marker = "arrow-green";
      } else if (isBr1) {
        stroke = "#f59e0b";
        marker = "arrow-amber";
      }

      const sx = src.x + src.w * (isBr0 ? 0.34 : isBr1 ? 0.66 : 0.5);
      const sy = src.y + src.h;
      const dx = dst.x + dst.w * 0.5;
      const dy = dst.y;

      let pathD = "";
      let lblX = (sx + dx) / 2;
      let lblY = (sy + dy) / 2;
      if (!isBack) {
        const midY = (sy + dy) / 2;
        pathD = `M ${sx} ${sy} C ${sx} ${midY}, ${dx} ${midY}, ${dx} ${dy - 6}`;
      } else {
        const sideX = Math.max(src.x + src.w, dst.x + dst.w) + 46;
        pathD = `M ${sx} ${sy} C ${sideX} ${sy + 30}, ${sideX} ${dy - 35}, ${dx} ${dy - 6}`;
        lblX = sideX - 10;
        lblY = (sy + dy) / 2;
      }

      const dash = isBack ? 'stroke-dasharray="5,4"' : "";
      edgeSvg += `<path d="${pathD}" fill="none" stroke="${stroke}" stroke-width="2" ${dash} marker-end="url(#${marker})" />`;

      if (e.condition) {
        const condShort =
          e.condition.length > 30 ? e.condition.slice(0, 28) + ".." : e.condition;
        edgeSvg += `
          <g transform="translate(${Math.round(lblX)}, ${Math.round(lblY)})">
            <rect x="-74" y="-9" width="148" height="17" rx="4" fill="#0b1120" stroke="${stroke}" stroke-width="1" opacity="0.92" />
            <text x="0" y="3" text-anchor="middle" fill="#cbd5e1" font-family="Consolas, monospace" font-size="10">${escSvg(condShort)}</text>
          </g>`;
      }
    });

    let nodesSvg = "";
    layout.nodes.forEach((n) => {
      const b = n.raw;
      const badgeCol = stopBadgeColor(b.stop_reason);
      const hdrTxt = `${n.id}  [${b.start_handler_rva || "-"}]`;
      const vipTxt = b.start_vip_rva
        ? `VIP ${b.start_vip_rva} (${b.steps_decoded || 0} steps)`
        : `${b.steps_decoded || 0} VM steps`;

      let linesHtml = "";
      if (n.preview.length > 0) {
        n.preview.forEach((ln, idx) => {
          const clip = ln.length > 34 ? ln.slice(0, 32) + ".." : ln;
          linesHtml += `<text x="10" y="${54 + idx * 16}" fill="#cbd5e1" font-family="Consolas, monospace" font-size="11">${escSvg(clip)}</text>`;
        });
      } else {
        linesHtml = `<text x="10" y="54" fill="#64748b" font-family="Consolas, monospace" font-size="11">/* click block for handler trace */</text>`;
      }

      nodesSvg += `
        <g class="cfg-node" data-bid="${escSvg(n.id)}" transform="translate(${n.x}, ${n.y})" style="cursor:pointer;">
          <rect class="cfg-node-box" x="0" y="0" width="${n.w}" height="${n.h}" rx="7" fill="#111827" stroke="#334155" stroke-width="1.6" />
          <rect x="0" y="0" width="${n.w}" height="24" rx="7" fill="#1e293b" />
          <circle cx="12" cy="12" r="4.5" fill="${badgeCol}" />
          <text x="23" y="16" fill="#f8fafc" font-family="Consolas, monospace" font-weight="700" font-size="11.5">${escSvg(hdrTxt)}</text>
          <text x="${n.w - 8}" y="16" text-anchor="end" fill="#94a3b8" font-family="Consolas, monospace" font-size="10">${escSvg(b.stop_reason || "")}</text>
          <text x="10" y="38" fill="#38bdf8" font-family="Consolas, monospace" font-size="10.5">${escSvg(vipTxt)}</text>
          ${linesHtml}
        </g>`;
    });

    svg.innerHTML = `
      <defs>
        <marker id="arrow-gray" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
        </marker>
        <marker id="arrow-green" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
        </marker>
        <marker id="arrow-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b" />
        </marker>
        <marker id="arrow-violet" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#a78bfa" />
        </marker>
      </defs>
      <g class="cfg-viewport">${edgeSvg}${nodesSvg}</g>
    `;

    hostEl.appendChild(svg);
    const vp = svg.querySelector(".cfg-viewport");

    function updateTransform() {
      vp.setAttribute("transform", `translate(${panX}, ${panY}) scale(${scale})`);
    }

    function highlightSelected() {
      svg.querySelectorAll(".cfg-node").forEach((g) => {
        const box = g.querySelector(".cfg-node-box");
        if (g.getAttribute("data-bid") === selectedId) {
          box.setAttribute("stroke", "#38bdf8");
          box.setAttribute("stroke-width", "2.6");
        } else {
          box.setAttribute("stroke", "#334155");
          box.setAttribute("stroke-width", "1.6");
        }
      });
    }

    function fitToView() {
      const rect = hostEl.getBoundingClientRect();
      const availW = Math.max(320, rect.width - 28);
      const availH = Math.max(300, rect.height - 28);
      scale = Math.min(1.15, availW / layout.width, availH / layout.height);
      scale = Math.max(0.28, scale);
      panX = Math.round((rect.width - layout.width * scale) / 2);
      panY = 18;
      updateTransform();
    }

    let dragging = false;
    let startMouseX = 0;
    let startMouseY = 0;

    svg.addEventListener("mousedown", (ev) => {
      if (ev.target.closest(".cfg-node")) return;
      dragging = true;
      startMouseX = ev.clientX - panX;
      startMouseY = ev.clientY - panY;
    });

    const onMouseMove = (ev) => {
      if (!dragging) return;
      panX = ev.clientX - startMouseX;
      panY = ev.clientY - startMouseY;
      updateTransform();
    };

    const onMouseUp = () => {
      dragging = false;
    };

    window.addEventListener("mousemove", onMouseMove);
    window.addEventListener("mouseup", onMouseUp);

    let destroyed = false;
    const destroy = () => {
      if (destroyed) return;
      destroyed = true;
      dragging = false;
      window.removeEventListener("mousemove", onMouseMove);
      window.removeEventListener("mouseup", onMouseUp);
    };

    svg.addEventListener(
      "wheel",
      (ev) => {
        ev.preventDefault();
        const factor = ev.deltaY < 0 ? 1.12 : 0.89;
        const nextScale = Math.min(2.5, Math.max(0.2, scale * factor));
        const rect = svg.getBoundingClientRect();
        const mx = ev.clientX - rect.left;
        const my = ev.clientY - rect.top;
        panX = mx - ((mx - panX) / scale) * nextScale;
        panY = my - ((my - panY) / scale) * nextScale;
        scale = nextScale;
        updateTransform();
      },
      { passive: false }
    );

    svg.querySelectorAll(".cfg-node").forEach((g) => {
      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        selectedId = g.getAttribute("data-bid");
        highlightSelected();
        const nodeObj = layout.nodeMap.get(selectedId);
        if (nodeObj && typeof onSelectBlock === "function") {
          onSelectBlock(nodeObj.raw);
        }
      });
    });

    fitToView();
    highlightSelected();
    if (typeof onSelectBlock === "function") {
      onSelectBlock(layout.nodes[0].raw);
    }

    return {
      fit: fitToView,
      zoomIn: () => {
        scale = Math.min(2.5, scale * 1.18);
        updateTransform();
      },
      zoomOut: () => {
        scale = Math.max(0.2, scale / 1.18);
        updateTransform();
      },
      destroy,
    };
  }

  window.VmpCfgRenderer = { mountCfgGraph };
})();
