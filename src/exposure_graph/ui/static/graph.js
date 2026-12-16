/*
 * Exposure graph view: the interactive graph in the exposure-graph test UI.
 *
 * A classic script (no modules, no dependencies, nothing fetched). It defines
 *
 *   window.ExposureGraphView.create(container, {onSelect}) -> view
 *
 * and the view has exactly these methods:
 *
 *   setData({nodes, edges, weights})  Draw a new graph and restart the layout. nodes are
 *                                     {id, type, label, attrs}, edges {src, dst, type, attrs},
 *                                     weights {nodeId: 0..1} (sets the radius, 6 to 18, and
 *                                     which labels stay on). Nodes that were already drawn
 *                                     start where they were, and the selection and highlight
 *                                     carry over for them. The same data again changes
 *                                     nothing.
 *   highlight(nodeIds)                Emphasise an ordered path: its nodes, numbered, and the
 *                                     edges between consecutive ids. Everything else dims.
 *   clearHighlight()
 *   select(nodeIdOrNull)              Select a node and centre on it; null clears. Returns
 *                                     false when the node isn't drawn.
 *   fit()                             Fit the drawn graph into the container.
 *   destroy()                         Remove the drawing, its listeners and any pending frame.
 *
 * options.onSelect(nodeIdOrNull) reports what the user did: clicking a node or pressing
 * Enter on it, clicking the background, or pressing Escape. The methods never call it: a
 * selected node that setData() no longer draws is quietly unselected, and the page, which
 * asked for the change, decides what to show.
 *
 * Layout: a force-directed simulation written from scratch, modelled on d3-force.
 * Starting positions come from a hash of each node id (no Math.random), so the same data
 * always settles the same way. Springs along edges, repulsion between nodes (exact up to
 * 400 nodes, Barnes-Hut above), gravity toward the centre, collision, and cooling. It
 * animates with requestAnimationFrame and stops once settled; setData and dragging a node
 * heat it up again.
 *
 * Safety: labels and ids come from file names, extension names and addresses that anyone
 * can set. Text is only ever written with textContent or setAttribute, never parsed as
 * HTML, and control and bidirectional formatting characters in labels are replaced with
 * U+FFFD, so a name like "invoice<U+202E>fdp.exe" can't pass itself off as a PDF.
 */
(function (global) {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  // Node types in legend order, with readable names. Colours are in graph.css (.egv-t-<type>).
  const NODE_TYPES = [
    ["person", "Person"],
    ["email_account", "Email account"],
    ["service_account", "Third-party account"],
    ["external_mailbox", "External mailbox"],
    ["file", "File"],
    ["folder", "Folder"],
    ["share", "Sharing link or grant"],
    ["device", "Device"],
    ["browser", "Browser"],
    ["browser_profile", "Browser profile"],
    ["extension", "Browser extension"],
    ["credential", "Saved password"],
    ["app", "App"],
    ["setting", "Setting"],
  ];
  const TYPE_NAMES = new Map(NODE_TYPES);
  const OTHER = "other";

  // "<source> <verb> <target>": mirrors VERB in graph/paths.py, plus runs_on.
  const VERBS = new Map([
    ["recovers", "can reset the password of"],
    ["controls", "controls"],
    ["authenticates", "signs in to"],
    ["reused_across", "is the same as"],
    ["stores", "stores"],
    ["has_session", "is signed in to"],
    ["has_access_to", "can read"],
    ["public_via", "opens"],
    ["shared_with", "opens"],
    ["receives_mail_of", "receives the mail of"],
    ["granted", "has access on"],
    ["runs_on", "runs on"],
  ]);

  // Drawing
  const R_MIN = 6;
  const R_MAX = 18;
  const ARROW_GAP = 1.5; // between an arrowhead's tip and the node it points at
  const CURVE_SPACING = 22; // between parallel or reciprocal edges joining the same two nodes
  const LABEL_MAX_CHARS = 32;
  const LABEL_CHAR_PX = 6.3; // rough width of one 11px character, to leave room for labels
  const AUTO_LABEL_WEIGHT = 0.5; // nodes at least this heavy keep their label on...
  const AUTO_LABEL_MAX = 25; // ...up to this many of them
  const ALL_LABELS_MAX_NODES = 30; // a graph this small labels every node
  const ZOOM_LABELS_SCALE = 1.6; // zoomed in this far, every label shows

  // Layout
  const LINK_DISTANCE = 42; // plus both radii
  const CHARGE = -150;
  const DIST_MIN2 = 1;
  const GRAVITY = 0.05;
  const COLLIDE_PAD = 4;
  const COLLIDE_STRENGTH = 0.7;
  const VELOCITY_KEEP = 0.6;
  const MAX_SPEED = 60;
  const ALPHA_MIN = 0.001;
  const ALPHA_DECAY = 1 - Math.pow(ALPHA_MIN, 1 / 300); // about 300 ticks from hot to cold
  const ALPHA_DECAY_LARGE = 1 - Math.pow(ALPHA_MIN, 1 / 150);
  const LARGE_GRAPH_NODES = 1000;
  const DRAG_ALPHA_TARGET = 0.3;
  const SETTLE_ALPHA = 0.05; // below this heat, stop as soon as nothing moves...
  const SETTLE_SPEED = 0.02; // ...faster than this (layout units per tick)
  const EXACT_CHARGE_MAX_NODES = 400;
  const BH_THETA2 = 0.81;
  const QUAD_MAX_DEPTH = 24;
  const WARMUP_MS = 40; // layout run before the first frame, so it doesn't start as a blob
  const FRAME_BUDGET_MS = 9;
  const FRAME_MAX_TICKS = 40;

  // Camera
  const MIN_SCALE = 0.05;
  const MAX_SCALE = 8;
  const FIT_MAX_SCALE = 1.5;
  const FOLLOW_MIN_SCALE = 1;
  const FIT_PADDING = 32;
  const OVERLAY_GAP = 8; // between the legend or zoom buttons and the part of the view kept clear
  const MIN_CLEAR_WIDTH = 240; // keep the open legend's strip clear only if this much is left
  const CAMERA_EASE = 0.25;
  const ZOOM_STEP = 1.3;
  const CLICK_SLOP = 4; // pixels a press may move and still count as a click
  const POINTER_FOCUS_MS = 500; // focus this soon after a press or release came from the pointer

  const MARKERS = { base: 6, faint: 6, active: 7, hl: 9 }; // arrowhead variants and sizes

  let instances = 0;

  // --- pure helpers -------------------------------------------------------------------

  function clamp(v, lo, hi) {
    return v < lo ? lo : v > hi ? hi : v;
  }

  function r1(v) {
    return Math.round(v * 10) / 10;
  }

  function now() {
    const perf = global.performance;
    return perf && typeof perf.now === "function" ? perf.now() : Date.now();
  }

  // Line breaks and tabs become spaces; other control characters and bidirectional
  // formatting characters become U+FFFD, so they show instead of rearranging the text.
  const SPACES = /[\t\n\r]+/g;
  const UNSAFE_CHARS = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

  function cleanText(value) {
    return String(value).replace(SPACES, " ").replace(UNSAFE_CHARS, "\ufffd");
  }

  function shorten(text, max) {
    if (text.length <= max) return text;
    const chars = Array.from(text); // by code point, so emoji and other pairs stay whole
    return chars.length <= max ? text : chars.slice(0, max - 1).join("") + "\u2026";
  }

  // FNV-1a with a murmur3 finaliser: a well-mixed 32-bit hash, deterministic per id and seed.
  function hash32(text, seed) {
    let h = (0x811c9dc5 ^ Math.imul(seed, 0x9e3779b1)) >>> 0;
    for (let i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    h ^= h >>> 16;
    h = Math.imul(h, 0x85ebca6b);
    h ^= h >>> 13;
    h = Math.imul(h, 0xc2b2ae35);
    h ^= h >>> 16;
    return h >>> 0;
  }

  function unitHash(text, seed) {
    return hash32(text, seed) / 4294967296;
  }

  // A point in a disc of the given radius, spread evenly over its area.
  function seedPosition(id, radius) {
    const angle = 2 * Math.PI * unitHash(id, 1);
    const dist = radius * Math.sqrt(unitHash(id, 2));
    return [dist * Math.cos(angle), dist * Math.sin(angle)];
  }

  function compareIds(a, b) {
    return a < b ? -1 : a > b ? 1 : 0;
  }

  // --- layout -------------------------------------------------------------------------
  // Layout nodes carry x, y, vx, vy, fx, fy (fixed while dragged), r and index. Springs are
  // {a, b, length, strength}, one per pair of joined nodes.
  //
  // Every force between two nodes is equal and opposite, and every node weighs the same,
  // so the forces come from one energy that damping can only lower, and the layout comes
  // to rest. (d3-force's degree-weighted springs, or charges that vary by node, break that
  // symmetry: a graph held warm, as while dragging, then keeps slowly turning.)

  function applySprings(springs, alpha) {
    for (let i = 0; i < springs.length; i++) {
      const s = springs[i];
      const a = s.a;
      const b = s.b;
      let dx = b.x + b.vx - a.x - a.vx;
      let dy = b.y + b.vy - a.y - a.vy;
      if (dx === 0 && dy === 0) {
        dx = 1e-3;
        dy = 1e-3;
      }
      const len = Math.sqrt(dx * dx + dy * dy);
      const f = ((len - s.length) / len) * alpha * s.strength * 0.5;
      dx *= f;
      dy *= f;
      b.vx -= dx;
      b.vy -= dy;
      a.vx += dx;
      a.vy += dy;
    }
  }

  function applyChargeExact(nodes, alpha) {
    const n = nodes.length;
    for (let i = 0; i < n; i++) {
      const a = nodes[i];
      for (let j = i + 1; j < n; j++) {
        const b = nodes[j];
        let dx = b.x - a.x;
        let dy = b.y - a.y;
        let l = dx * dx + dy * dy;
        if (l === 0) {
          dx = 1e-3; // same spot: push apart along a fixed diagonal, not at random
          dy = 1e-3;
          l = 2e-6;
        }
        if (l < DIST_MIN2) l = Math.sqrt(DIST_MIN2 * l);
        const k = (CHARGE * alpha) / l;
        a.vx += dx * k;
        a.vy += dy * k;
        b.vx -= dx * k;
        b.vy -= dy * k;
      }
    }
  }

  // A Barnes-Hut cell: its bodies (a leaf) or four children, and how many nodes it holds
  // and their centre, so a far-away cell can stand in for all of them.
  function newQuad(x0, y0, size) {
    return { x0, y0, size, bodies: [], kids: null, count: 0, cx: 0, cy: 0 };
  }

  function quadChild(q, x, y) {
    const half = q.size / 2;
    const right = x >= q.x0 + half ? 1 : 0;
    const below = y >= q.y0 + half ? 1 : 0;
    const i = right + 2 * below;
    return q.kids[i] || (q.kids[i] = newQuad(q.x0 + right * half, q.y0 + below * half, half));
  }

  function quadInsert(root, n) {
    let q = root;
    let depth = 0;
    for (;;) {
      if (q.kids) {
        q = quadChild(q, n.x, n.y);
        depth++;
      } else if (q.bodies.length === 0 || depth >= QUAD_MAX_DEPTH) {
        q.bodies.push(n); // a leaf deep enough holds every body that shares its spot
        return;
      } else {
        const old = q.bodies;
        q.bodies = [];
        q.kids = [null, null, null, null];
        for (const b of old) quadChild(q, b.x, b.y).bodies.push(b);
      }
    }
  }

  function quadAccumulate(q) {
    let count = 0;
    let cx = 0;
    let cy = 0;
    if (q.kids) {
      for (const c of q.kids) {
        if (!c) continue;
        quadAccumulate(c);
        count += c.count;
        cx += c.cx * c.count;
        cy += c.cy * c.count;
      }
    } else {
      for (const b of q.bodies) {
        count++;
        cx += b.x;
        cy += b.y;
      }
    }
    q.count = count;
    q.cx = count ? cx / count : q.x0 + q.size / 2;
    q.cy = count ? cy / count : q.y0 + q.size / 2;
  }

  // Barnes-Hut: a cell far enough away (size / distance < theta) acts as one body.
  function applyChargeTree(nodes, alpha) {
    let x0 = Infinity;
    let y0 = Infinity;
    let x1 = -Infinity;
    let y1 = -Infinity;
    for (const n of nodes) {
      if (n.x < x0) x0 = n.x;
      if (n.y < y0) y0 = n.y;
      if (n.x > x1) x1 = n.x;
      if (n.y > y1) y1 = n.y;
    }
    const root = newQuad(x0, y0, Math.max(x1 - x0, y1 - y0, 1) * 1.0001);
    for (const n of nodes) quadInsert(root, n);
    quadAccumulate(root);
    const stack = [];
    for (const n of nodes) {
      stack.push(root);
      while (stack.length) {
        const q = stack.pop();
        if (!q.kids) {
          for (const b of q.bodies) {
            if (b === n) continue;
            let dx = b.x - n.x;
            let dy = b.y - n.y;
            let l = dx * dx + dy * dy;
            if (l === 0) {
              dx = n.index < b.index ? 1e-3 : -1e-3;
              dy = dx;
              l = 2e-6;
            }
            if (l < DIST_MIN2) l = Math.sqrt(DIST_MIN2 * l);
            const k = (CHARGE * alpha) / l;
            n.vx += dx * k;
            n.vy += dy * k;
          }
          continue;
        }
        const dx = q.cx - n.x;
        const dy = q.cy - n.y;
        let l = dx * dx + dy * dy;
        const inside = n.x >= q.x0 && n.x < q.x0 + q.size && n.y >= q.y0 && n.y < q.y0 + q.size;
        if (!inside && q.size * q.size < BH_THETA2 * l) {
          if (l < DIST_MIN2) l = Math.sqrt(DIST_MIN2 * l);
          const k = (q.count * CHARGE * alpha) / l;
          n.vx += dx * k;
          n.vy += dy * k;
        } else {
          for (const c of q.kids) if (c) stack.push(c);
        }
      }
    }
  }

  function applyGravity(nodes, alpha) {
    const k = GRAVITY * alpha;
    for (const n of nodes) {
      n.vx -= n.x * k;
      n.vy -= n.y * k;
    }
  }

  // Keep circles from overlapping, using where each node is about to be and a grid of
  // cells big enough that only neighbouring cells can hold overlapping nodes.
  function applyCollide(nodes) {
    const cell = 2 * (R_MAX + COLLIDE_PAD);
    const grid = new Map();
    const key = (gx, gy) => (gx + 0x8000) * 0x10000 + (gy + 0x8000);
    for (const n of nodes) {
      n.px = n.x + n.vx;
      n.py = n.y + n.vy;
      n.gx = Math.floor(n.px / cell);
      n.gy = Math.floor(n.py / cell);
      const k = key(n.gx, n.gy);
      const bucket = grid.get(k);
      if (bucket) bucket.push(n);
      else grid.set(k, [n]);
    }
    for (const a of nodes) {
      for (let ox = -1; ox <= 1; ox++) {
        for (let oy = -1; oy <= 1; oy++) {
          const bucket = grid.get(key(a.gx + ox, a.gy + oy));
          if (!bucket) continue;
          for (const b of bucket) {
            if (b.index <= a.index) continue;
            const rr = a.r + b.r + COLLIDE_PAD;
            let dx = a.px - b.px;
            let dy = a.py - b.py;
            let l = dx * dx + dy * dy;
            if (l >= rr * rr) continue;
            if (l === 0) {
              dx = -1e-3;
              dy = -1e-3;
              l = 2e-6;
            }
            const d = Math.sqrt(l);
            const f = ((rr - d) / d) * COLLIDE_STRENGTH * 0.5;
            a.vx += dx * f;
            a.vy += dy * f;
            b.vx -= dx * f;
            b.vy -= dy * f;
          }
        }
      }
    }
  }

  function integrate(nodes) {
    let maxSpeed = 0;
    for (const n of nodes) {
      if (n.fx !== null) {
        n.x = n.fx;
        n.y = n.fy;
        n.vx = 0;
        n.vy = 0;
        continue;
      }
      n.vx *= VELOCITY_KEEP;
      n.vy *= VELOCITY_KEEP;
      const speed2 = n.vx * n.vx + n.vy * n.vy;
      if (speed2 > MAX_SPEED * MAX_SPEED) {
        const k = MAX_SPEED / Math.sqrt(speed2);
        n.vx *= k;
        n.vy *= k;
      }
      n.x += n.vx;
      n.y += n.vy;
      if (!Number.isFinite(n.x) || !Number.isFinite(n.y)) {
        const p = seedPosition(n.id, 50); // can't happen with sane input; recover anyway
        n.x = p[0];
        n.y = p[1];
        n.vx = 0;
        n.vy = 0;
      }
      const speed = Math.abs(n.vx) + Math.abs(n.vy);
      if (speed > maxSpeed) maxSpeed = speed;
    }
    return maxSpeed;
  }

  function tickLayout(L) {
    L.alpha += (L.alphaTarget - L.alpha) * L.alphaDecay;
    const nodes = L.nodes;
    applySprings(L.springs, L.alpha);
    if (nodes.length <= EXACT_CHARGE_MAX_NODES) applyChargeExact(nodes, L.alpha);
    else applyChargeTree(nodes, L.alpha);
    applyGravity(nodes, L.alpha);
    applyCollide(nodes);
    const maxSpeed = integrate(nodes);
    if (L.alphaTarget === 0 && L.alpha < SETTLE_ALPHA && maxSpeed < SETTLE_SPEED) L.alpha = 0;
  }

  // --- the view -----------------------------------------------------------------------

  function create(container, options) {
    if (!container || typeof container.appendChild !== "function") {
      throw new TypeError("ExposureGraphView.create needs a container element.");
    }
    const onSelect = options && typeof options.onSelect === "function" ? options.onSelect : null;
    const doc = container.ownerDocument || global.document;
    const uid = "egv" + ++instances;
    const reducedMotion = Boolean(
      typeof global.matchMedia === "function" &&
        global.matchMedia("(prefers-reduced-motion: reduce)").matches
    );

    function h(tag, className, parent, text) {
      const el = doc.createElement(tag);
      if (className) el.className = className;
      if (text !== undefined) el.textContent = text;
      if (parent) parent.appendChild(el);
      return el;
    }

    function s(tag, attrs, parent) {
      const el = doc.createElementNS(SVG_NS, tag);
      if (attrs) for (const k of Object.keys(attrs)) el.setAttribute(k, String(attrs[k]));
      if (parent) parent.appendChild(el);
      return el;
    }

    function clear(el) {
      while (el.firstChild) el.removeChild(el.firstChild);
    }

    // --- DOM ---
    const rootEl = h("div", "egv");
    rootEl.setAttribute("role", "region");
    rootEl.setAttribute("aria-label", "Exposure graph");

    const svg = s("svg", {
      class: "egv-svg",
      role: "group",
      "aria-label": "Graph. Tab to a node and press Enter to select it; Escape clears the selection.",
    }, rootEl);
    const defs = s("defs", null, svg);
    for (const name of Object.keys(MARKERS)) {
      const size = MARKERS[name];
      const marker = s("marker", {
        id: uid + "-arrow-" + name,
        class: "egv-marker egv-marker--" + name,
        viewBox: "0 0 10 10",
        refX: 10,
        refY: 5,
        markerWidth: size,
        markerHeight: size,
        markerUnits: "userSpaceOnUse",
        orient: "auto",
      }, defs);
      s("path", { d: "M0,0L10,5L0,10z" }, marker);
    }
    const viewport = s("g", { class: "egv-viewport" }, svg);
    const edgeLayer = s("g", { class: "egv-edges" }, viewport);
    const nodeLayer = s("g", { class: "egv-nodes" }, viewport);
    const labelLayer = s("g", { class: "egv-labels", "aria-hidden": "true" }, viewport);

    const controls = h("div", "egv-controls", rootEl);
    const zoomInBtn = h("button", "egv-btn", controls, "+");
    const zoomOutBtn = h("button", "egv-btn", controls, "\u2212");
    const fitBtn = h("button", "egv-btn egv-btn--text", controls, "Fit");
    for (const [btn, text] of [[zoomInBtn, "Zoom in"], [zoomOutBtn, "Zoom out"], [fitBtn, "Fit the graph"]]) {
      btn.setAttribute("type", "button");
      btn.setAttribute("aria-label", text);
      btn.setAttribute("title", text);
    }

    const legend = h("details", "egv-legend", rootEl);
    legend.open = true;
    h("summary", "", legend, "Legend");
    const legendTypes = h("ul", "egv-legend-types", legend);
    const legendEdges = h("ul", "egv-legend-edges", legend);
    h("p", "egv-legend-hint", legend,
      "Drag a node to move it, or the background to pan; scroll to zoom. Point at a type to pick out " +
      "its nodes.");

    const empty = h("p", "egv-empty", rootEl, "No nodes to show.");
    container.appendChild(rootEl);

    // --- state ---
    let destroyed = false;
    let frameId = 0;
    let width = 0;
    let height = 0;
    let nodes = []; // sorted by id: the layout's order
    let edges = [];
    let byId = new Map();
    let nodeEls = new WeakMap();
    const legendTypeOf = new WeakMap();
    const layout = { nodes: [], springs: [], alpha: 0, alphaTarget: 0, alphaDecay: ALPHA_DECAY };
    let positionsDirty = false;
    let labelsDirty = false;
    let labelScale = 0;
    let zoomedIn = false;
    let allLabels = false;

    let cam = { x: 0, y: 0, k: 1 };
    let clearArea = null; // the part of the view no overlay covers; null: measure again
    let cameraMode = "fit"; // "fit" | "frame" (the highlight) | "follow" (followNode) | "manual"
    let snapCamera = true;
    let followNode = null; // centred while the layout moves it: the node select() asked for
    let followK = 1;

    let selected = null;
    let hovered = null;
    let focused = null;
    let typeFocus = null;
    let hlIds = [];
    let hlNodes = [];
    let hlEdges = [];
    let gesture = null;
    let pointerFocusUntil = 0;
    let inCallback = false;

    const listeners = [];
    function listen(target, type, fn, opts) {
      target.addEventListener(type, fn, opts);
      listeners.push([target, type, fn, opts]);
    }

    let resizeObserver = null;
    if (typeof global.ResizeObserver === "function") {
      resizeObserver = new global.ResizeObserver((entries) => {
        const box = entries[entries.length - 1].contentRect;
        setSize(box.width, box.height);
      });
      resizeObserver.observe(rootEl);
    }
    width = rootEl.clientWidth || 0;
    height = rootEl.clientHeight || 0;

    function setSize(w, hgt) {
      if (destroyed || (w === width && hgt === height)) return;
      const hadSize = width > 0 && height > 0;
      if (cameraMode === "manual" && hadSize) {
        cam.x += (w - width) / 2; // keep what was in the middle in the middle
        cam.y += (hgt - height) / 2;
      }
      if (!hadSize) snapCamera = true;
      width = w;
      height = hgt;
      clearArea = null;
      requestFrame();
    }

    // --- frames ---
    function requestFrame() {
      if (!frameId && !destroyed) frameId = global.requestAnimationFrame(frame);
    }

    function frame() {
      frameId = 0;
      if (destroyed) return;
      if (!resizeObserver) setSize(rootEl.clientWidth || 0, rootEl.clientHeight || 0);
      let hot = false;
      if (layout.alpha >= ALPHA_MIN && nodes.length) {
        const start = now();
        let ticks = 0;
        do {
          tickLayout(layout);
          ticks++;
        } while (layout.alpha >= ALPHA_MIN && ticks < FRAME_MAX_TICKS && now() - start < FRAME_BUDGET_MS);
        positionsDirty = true;
        hot = layout.alpha >= ALPHA_MIN;
      }
      const moving = stepCamera();
      render();
      if (hot || moving) requestFrame();
    }

    // --- rendering ---
    function render() {
      viewport.setAttribute("transform",
        "translate(" + r1(cam.x) + "," + r1(cam.y) + ") scale(" + Math.round(cam.k * 1e4) / 1e4 + ")");
      if (positionsDirty) {
        positionsDirty = false;
        labelsDirty = true;
        for (const n of nodes) n.el.setAttribute("transform", "translate(" + r1(n.x) + "," + r1(n.y) + ")");
        for (const e of edges) {
          const d = edgePath(e);
          if (d === e.d) continue;
          e.d = d;
          const hide = d === ""; // the two circles overlap; hide it rather than draw nonsense
          if (hide !== e.hidden) {
            e.hidden = hide;
            e.el.classList.toggle("egv-edge--hidden", hide);
          }
          if (!hide) {
            e.line.setAttribute("d", d);
            e.hit.setAttribute("d", d);
          }
        }
      }
      const z = cam.k >= ZOOM_LABELS_SCALE;
      if (z !== zoomedIn) {
        zoomedIn = z;
        for (const n of nodes) refreshLabel(n);
      }
      if (labelsDirty || cam.k !== labelScale) {
        labelsDirty = false;
        labelScale = cam.k;
        for (const n of nodes) if (n.labelOn) placeLabel(n);
      }
    }

    function placeLabel(n) {
      n.labelEl.setAttribute("transform",
        "translate(" + r1(n.x + n.r) + "," + r1(n.y) + ") scale(" + Math.round(1e4 / cam.k) / 1e4 + ")");
    }

    // From the edge of one circle to just short of the other's; parallel and reciprocal
    // edges bend away from the straight line by e.bend, on a side fixed by the node order.
    function edgePath(e) {
      const a = e.src;
      const b = e.dst;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const d = Math.sqrt(dx * dx + dy * dy);
      if (d < a.r + b.r + ARROW_GAP + 1) return ""; // overlapping: nothing to draw
      if (e.bend === 0) {
        const ux = dx / d;
        const uy = dy / d;
        return "M" + r1(a.x + ux * a.r) + "," + r1(a.y + uy * a.r) +
          "L" + r1(b.x - ux * (b.r + ARROW_GAP)) + "," + r1(b.y - uy * (b.r + ARROW_GAP));
      }
      const side = a.index < b.index ? 1 : -1;
      const cx = (a.x + b.x) / 2 - (dy / d) * side * e.bend * 2; // a quadratic's apex is half way
      const cy = (a.y + b.y) / 2 + (dx / d) * side * e.bend * 2; // to its control point
      const start = toward(a, cx, cy, a.r);
      const end = toward(b, cx, cy, b.r + ARROW_GAP);
      return "M" + r1(start[0]) + "," + r1(start[1]) + "Q" + r1(cx) + "," + r1(cy) +
        " " + r1(end[0]) + "," + r1(end[1]);
    }

    function toward(n, x, y, dist) {
      const dx = x - n.x;
      const dy = y - n.y;
      const d = Math.sqrt(dx * dx + dy * dy) || 1;
      return [n.x + (dx / d) * dist, n.y + (dy / d) * dist];
    }

    // --- labels, hover, selection ---
    function labelShown(n) {
      if (n === selected || n === hovered || n === focused) return true;
      if (hlNodes.length) return n.hl;
      return n.auto || allLabels || zoomedIn;
    }

    function refreshLabel(n) {
      const on = labelShown(n);
      if (on !== n.labelOn) {
        n.labelOn = on;
        n.labelEl.classList.toggle("egv-label--on", on);
      }
      if (on) placeLabel(n);
    }

    function setLabelText(n) {
      const text = n.step ? n.step + ". " + n.short : n.short;
      n.labelEl.textContent = text;
      n.labelPx = Array.from(text).length * LABEL_CHAR_PX + 4;
      n.labelEl.classList.toggle("egv-label--hl", Boolean(n.step));
    }

    function isActive(n) {
      return n === selected || n === hovered || n === focused;
    }

    function refreshEdge(e) {
      const active = isActive(e.src) || isActive(e.dst);
      if (active !== e.active) {
        e.active = active;
        e.el.classList.toggle("egv-edge--active", active);
      }
      const marker = e.hl ? "hl" : active ? "active" : e.typeKey === "runs_on" ? "faint" : "base";
      if (marker !== e.marker) {
        e.marker = marker;
        e.line.setAttribute("marker-end", "url(#" + uid + "-arrow-" + marker + ")");
      }
    }

    function refreshNode(n) {
      n.el.classList.toggle("egv-node--selected", n === selected);
      n.el.classList.toggle("egv-node--hover", n === hovered);
      n.el.setAttribute("aria-pressed", n === selected ? "true" : "false");
      for (const e of n.edges) refreshEdge(e);
      refreshLabel(n);
    }

    function setSelected(n) {
      if (selected === n) return;
      const old = selected;
      selected = n;
      if (old) refreshNode(old);
      if (n) refreshNode(n);
    }

    function setHovered(n) {
      if (hovered === n) return;
      const old = hovered;
      hovered = n;
      if (old) refreshNode(old);
      if (n) refreshNode(n);
    }

    function setFocused(n) {
      if (focused === n) return;
      const old = focused;
      focused = n;
      if (old) refreshNode(old);
      if (n) refreshNode(n);
    }

    function emitSelect(id) {
      if (!onSelect) return;
      inCallback = true;
      try {
        onSelect(id);
      } finally {
        inCallback = false;
      }
    }

    // A user action: tell the page. Clicking empty space only reports a change.
    function userSelect(n) {
      const changed = selected !== n;
      setSelected(n);
      if (!n && cameraMode === "follow") cameraMode = "manual";
      if (n) emitSelect(n.id);
      else if (changed) emitSelect(null);
    }

    function setTypeFocus(type) {
      if (type === typeFocus) return;
      typeFocus = type;
      rootEl.classList.toggle("egv--typefocus", type !== null);
      for (const n of nodes) {
        n.el.classList.toggle("egv-node--typefocus", n.typeKey === type);
        n.labelEl.classList.toggle("egv-label--typefocus", n.typeKey === type);
      }
    }

    // --- highlight ---
    function applyHighlight(ids) {
      for (const n of hlNodes) {
        n.hl = false;
        n.step = 0;
        n.el.classList.remove("egv-node--hl");
        setLabelText(n);
      }
      for (const e of hlEdges) {
        e.hl = false;
        e.el.classList.remove("egv-edge--hl");
        refreshEdge(e);
      }
      hlIds = ids;
      hlNodes = [];
      hlEdges = [];
      let prev = null;
      ids.forEach((id, i) => {
        const n = byId.get(id) || null;
        if (n && !n.hl) {
          n.hl = true;
          n.step = ids.length > 1 ? i + 1 : 0;
          n.el.classList.add("egv-node--hl");
          setLabelText(n);
          hlNodes.push(n);
        }
        if (n && prev && n !== prev) {
          let between = prev.edges.filter((e) => e.src === prev && e.dst === n);
          if (!between.length) between = prev.edges.filter((e) => e.src === n && e.dst === prev);
          for (const e of between) {
            if (e.hl) continue;
            e.hl = true;
            e.el.classList.add("egv-edge--hl");
            refreshEdge(e);
            hlEdges.push(e);
          }
        }
        prev = n; // a step that isn't drawn breaks the chain
      });
      if (!hlNodes.length) hlIds = [];
      rootEl.classList.toggle("egv--hl", hlNodes.length > 0);
      for (const n of nodes) refreshLabel(n);
    }

    // --- camera ---
    function bounds(list, k) {
      let x0 = Infinity;
      let y0 = Infinity;
      let x1 = -Infinity;
      let y1 = -Infinity;
      for (const n of list) {
        const right = k > 0 && n.labelOn ? n.r + n.labelPx / k : n.r;
        if (n.x - n.r < x0) x0 = n.x - n.r;
        if (n.y - n.r < y0) y0 = n.y - n.r;
        if (n.x + right > x1) x1 = n.x + right;
        if (n.y + n.r > y1) y1 = n.y + n.r;
      }
      return [x0, y0, x1, y1];
    }

    // The part of the view (in container pixels) that the legend and the zoom buttons leave
    // clear: below the buttons, and right of the open legend when that leaves enough room
    // (in a narrow view the legend overlaps the drawing instead). Fitting, framing a path and
    // centring a node all aim at it, so nothing they show ends up under the legend.
    function viewArea() {
      if (clearArea) return clearArea;
      const pad = Math.min(FIT_PADDING, width / 4, height / 4);
      let x0 = pad;
      let y0 = pad;
      if (!controls.hidden) y0 = Math.max(y0, controls.offsetTop + controls.offsetHeight + OVERLAY_GAP);
      if (!legend.hidden) {
        const right = legend.offsetLeft + legend.offsetWidth + OVERLAY_GAP;
        if (!legend.open) y0 = Math.max(y0, legend.offsetTop + legend.offsetHeight + OVERLAY_GAP);
        else if (width - right - pad >= Math.max(MIN_CLEAR_WIDTH, width * 0.4)) x0 = Math.max(x0, right);
      }
      clearArea = {
        x0,
        y0,
        x1: Math.max(x0 + 1, width - pad),
        y1: Math.max(y0 + 1, height - pad),
      };
      return clearArea;
    }

    function fitTransform(list) {
      const area = viewArea();
      const cx = (area.x0 + area.x1) / 2;
      const cy = (area.y0 + area.y1) / 2;
      if (!list.length) return { x: cx, y: cy, k: 1 };
      const availW = area.x1 - area.x0;
      const availH = area.y1 - area.y0;
      const scaleFor = (box) => clamp(
        Math.min(availW / Math.max(box[2] - box[0], 1), availH / Math.max(box[3] - box[1], 1)),
        MIN_SCALE, FIT_MAX_SCALE);
      let box = bounds(list, 0);
      box = bounds(list, scaleFor(box)); // again, leaving room for labels at that scale
      const k = scaleFor(box);
      return { x: cx - (k * (box[0] + box[2])) / 2, y: cy - (k * (box[1] + box[3])) / 2, k };
    }

    function cameraTarget() {
      if (!(width > 0 && height > 0)) return null;
      if (cameraMode === "follow") {
        const n = followNode;
        if (!n) return null;
        const area = viewArea();
        return {
          x: (area.x0 + area.x1) / 2 - n.x * followK,
          y: (area.y0 + area.y1) / 2 - n.y * followK,
          k: followK,
        };
      }
      return fitTransform(cameraMode === "frame" && hlNodes.length ? hlNodes : nodes);
    }

    function follow(n, k) {
      followNode = n;
      followK = clamp(k, MIN_SCALE, MAX_SCALE);
      cameraMode = "follow";
      requestFrame();
    }

    function onScreen(n) {
      const area = viewArea();
      const x = cam.x + n.x * cam.k;
      const y = cam.y + n.y * cam.k;
      const m = n.r * cam.k;
      return x - m >= area.x0 && x + m <= area.x1 && y - m >= area.y0 && y + m <= area.y1;
    }

    // Ease toward the target, moving the point at the centre of the view and the zoom
    // (in log space) together, so the view doesn't swing. Returns whether it's still moving.
    function stepCamera() {
      if (cameraMode === "manual") return false;
      const target = cameraTarget();
      if (!target) return false;
      if (snapCamera || reducedMotion) {
        snapCamera = false;
        cam = target;
        return false;
      }
      const lk = Math.log(cam.k);
      const tk = Math.log(target.k);
      const cx = (width / 2 - cam.x) / cam.k;
      const cy = (height / 2 - cam.y) / cam.k;
      const tx = (width / 2 - target.x) / target.k;
      const ty = (height / 2 - target.y) / target.k;
      const k = Math.exp(lk + (tk - lk) * CAMERA_EASE);
      if (Math.abs(tk - lk) < 2e-3 && Math.abs(tx - cx) * k < 0.5 && Math.abs(ty - cy) * k < 0.5) {
        cam = target;
        return false;
      }
      const nx = cx + (tx - cx) * CAMERA_EASE;
      const ny = cy + (ty - cy) * CAMERA_EASE;
      cam = { x: width / 2 - nx * k, y: height / 2 - ny * k, k };
      return true;
    }

    function zoomAt(px, py, factor) {
      if (!Number.isFinite(factor) || factor <= 0) return;
      const k = clamp(cam.k * factor, MIN_SCALE, MAX_SCALE);
      cam = { x: px - ((px - cam.x) / cam.k) * k, y: py - ((py - cam.y) / cam.k) * k, k };
      cameraMode = "manual";
      requestFrame();
    }

    function zoomBy(factor) {
      const area = viewArea();
      zoomAt((area.x0 + area.x1) / 2, (area.y0 + area.y1) / 2, factor);
    }

    // --- events ---
    function closestNode(target) {
      const el = target && typeof target.closest === "function" ? target.closest(".egv-node") : null;
      return (el && nodeEls.get(el)) || null;
    }

    function localPoint(e) {
      const box = svg.getBoundingClientRect();
      return [e.clientX - box.left, e.clientY - box.top];
    }

    function onPointerDown(e) {
      pointerFocusUntil = now() + POINTER_FOCUS_MS;
      if (gesture || (e.pointerType === "mouse" && e.button !== 0)) return;
      const n = closestNode(e.target);
      const p = localPoint(e);
      const dx = n ? n.x - (p[0] - cam.x) / cam.k : 0; // keeps the grab point under the pointer
      const dy = n ? n.y - (p[1] - cam.y) / cam.k : 0;
      gesture = { id: e.pointerId, node: n, x0: p[0], y0: p[1], x: p[0], y: p[1], moved: false, dx, dy };
      if (!n) e.preventDefault(); // no text selection or focus change when panning
      try {
        svg.setPointerCapture(e.pointerId);
      } catch (err) {
        // The pointer is already gone; the gesture ends with pointerup or pointercancel.
      }
    }

    function onPointerMove(e) {
      if (!gesture || e.pointerId !== gesture.id) return;
      const p = localPoint(e);
      if (!gesture.moved) {
        if (Math.abs(p[0] - gesture.x0) + Math.abs(p[1] - gesture.y0) < CLICK_SLOP) return;
        gesture.moved = true;
        cameraMode = "manual";
        if (gesture.node) {
          rootEl.classList.add("egv--dragging");
          layout.alphaTarget = DRAG_ALPHA_TARGET;
          layout.alpha = Math.max(layout.alpha, 0.1);
        } else {
          rootEl.classList.add("egv--panning");
        }
      }
      const n = gesture.node;
      if (n) {
        n.fx = (p[0] - cam.x) / cam.k + gesture.dx;
        n.fy = (p[1] - cam.y) / cam.k + gesture.dy;
        n.x = n.fx;
        n.y = n.fy;
        positionsDirty = true;
      } else {
        cam = { x: cam.x + p[0] - gesture.x, y: cam.y + p[1] - gesture.y, k: cam.k };
      }
      gesture.x = p[0];
      gesture.y = p[1];
      requestFrame();
    }

    function endGesture(e, cancelled) {
      pointerFocusUntil = now() + POINTER_FOCUS_MS;
      if (!gesture || e.pointerId !== gesture.id) return;
      const g = gesture;
      gesture = null;
      try {
        if (svg.hasPointerCapture(e.pointerId)) svg.releasePointerCapture(e.pointerId);
      } catch (err) {
        // Already released.
      }
      rootEl.classList.remove("egv--dragging", "egv--panning");
      if (g.node && g.moved) {
        g.node.fx = null; // let go: the layout settles around where it was dropped
        g.node.fy = null;
        layout.alphaTarget = 0;
        requestFrame();
        return;
      }
      if (g.moved || cancelled) return;
      if (g.node) {
        if (typeof g.node.el.focus === "function") g.node.el.focus({ preventScroll: true });
        userSelect(g.node);
      } else {
        if (focused && typeof focused.el.blur === "function") focused.el.blur();
        userSelect(null);
      }
    }

    function onPointerUp(e) {
      endGesture(e, false);
    }

    function onPointerCancel(e) {
      endGesture(e, true);
    }

    function onPointerOver(e) {
      if (!gesture) setHovered(closestNode(e.target));
    }

    function onPointerLeave() {
      if (!gesture) setHovered(null);
    }

    function onWheel(e) {
      if (!nodes.length) return;
      e.preventDefault();
      let dy = e.deltaY;
      if (e.deltaMode === 1) dy *= 16;
      else if (e.deltaMode === 2) dy *= height || 400;
      const p = localPoint(e);
      zoomAt(p[0], p[1], Math.exp(-clamp(dy, -100, 100) * (e.ctrlKey ? 0.01 : 0.002)));
    }

    function onKeyDown(e) {
      if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
      const key = e.key;
      if (key === "Escape") {
        if (selected) {
          e.preventDefault();
          userSelect(null);
        }
        return;
      }
      const n = closestNode(e.target);
      if (n && (key === "Enter" || key === " ")) {
        e.preventDefault();
        userSelect(n);
      } else if (key === "+" || key === "=") {
        e.preventDefault();
        zoomBy(ZOOM_STEP);
      } else if (key === "-" || key === "_") {
        e.preventDefault();
        zoomBy(1 / ZOOM_STEP);
      } else if (key === "0") {
        e.preventDefault();
        fit();
      }
    }

    // Tab reached a node outside the view: bring it in at once, before the browser scrolls the
    // page toward it. Focus that a press or a click brings never moves the view.
    function onFocusIn(e) {
      const n = closestNode(e.target);
      setFocused(n);
      if (!n || gesture || now() < pointerFocusUntil || !(width > 0 && height > 0) || onScreen(n)) return;
      follow(n, cam.k);
      cam = cameraTarget();
      render();
    }

    function onFocusOut(e) {
      if (focused && e.target === focused.el) setFocused(null);
    }

    function legendType(target) {
      const el = target && typeof target.closest === "function" ? target.closest(".egv-legend-item") : null;
      return el ? legendTypeOf.get(el) || null : null;
    }

    listen(svg, "pointerdown", onPointerDown);
    listen(svg, "pointermove", onPointerMove);
    listen(svg, "pointerup", onPointerUp);
    listen(svg, "pointercancel", onPointerCancel);
    listen(svg, "lostpointercapture", onPointerCancel);
    listen(svg, "pointerover", onPointerOver);
    listen(svg, "pointerleave", onPointerLeave);
    listen(svg, "wheel", onWheel, { passive: false });
    listen(rootEl, "keydown", onKeyDown);
    listen(rootEl, "focusin", onFocusIn);
    listen(rootEl, "focusout", onFocusOut);
    listen(zoomInBtn, "click", () => zoomBy(ZOOM_STEP));
    listen(zoomOutBtn, "click", () => zoomBy(1 / ZOOM_STEP));
    listen(fitBtn, "click", () => fit());
    listen(legendTypes, "pointerover", (e) => setTypeFocus(legendType(e.target)));
    listen(legendTypes, "pointerleave", () => setTypeFocus(null));
    listen(legendTypes, "focusin", (e) => setTypeFocus(legendType(e.target)));
    listen(legendTypes, "focusout", () => setTypeFocus(null));
    // Opening or closing the legend changes the part of the view it leaves clear.
    listen(legend, "toggle", () => {
      clearArea = null;
      if (cameraMode === "fit" || cameraMode === "frame" || cameraMode === "follow") requestFrame();
    });

    // --- building a drawing ---
    function readNodes(data) {
      const raw = data && Array.isArray(data.nodes) ? data.nodes : [];
      const weights = data && data.weights && typeof data.weights === "object" ? data.weights : {};
      const map = new Map();
      for (const item of raw) {
        if (!item || typeof item !== "object" || item.id === null || item.id === undefined) continue;
        const id = String(item.id);
        if (map.has(id)) continue;
        const type = item.type === null || item.type === undefined ? "" : String(item.type);
        const typeKey = TYPE_NAMES.has(type) ? type : OTHER;
        const label = cleanText(item.label === null || item.label === undefined ? "" : item.label).trim() ||
          cleanText(id);
        let weight = Object.prototype.hasOwnProperty.call(weights, id) ? Number(weights[id]) : 0;
        weight = Number.isFinite(weight) ? clamp(weight, 0, 1) : 0;
        const r = R_MIN + (R_MAX - R_MIN) * weight;
        map.set(id, {
          id,
          type,
          typeKey,
          typeName: TYPE_NAMES.get(type) || (type ? "Other (" + shorten(cleanText(type), 24) + ")" : "Other"),
          label,
          short: shorten(label, LABEL_MAX_CHARS),
          weight,
          r,
          index: 0,
          x: 0,
          y: 0,
          vx: 0,
          vy: 0,
          fx: null,
          fy: null,
          edges: [],
          auto: false,
          hl: false,
          step: 0,
          labelOn: false,
          labelPx: 0,
          el: null,
          labelEl: null,
        });
      }
      return map;
    }

    function readEdges(data, map) {
      const raw = data && Array.isArray(data.edges) ? data.edges : [];
      const seen = new Set();
      const list = [];
      for (const item of raw) {
        if (!item || typeof item !== "object") continue;
        const a = map.get(String(item.src));
        const b = map.get(String(item.dst));
        if (!a || !b || a === b) continue;
        const type = item.type === null || item.type === undefined ? "" : String(item.type);
        const key = a.id + "\u0000" + b.id + "\u0000" + type;
        if (seen.has(key)) continue;
        seen.add(key);
        list.push({
          src: a,
          dst: b,
          type,
          typeKey: VERBS.has(type) ? type : OTHER,
          bend: 0,
          hl: false,
          active: false,
          hidden: false,
          marker: "",
          d: null,
          el: null,
          line: null,
          hit: null,
        });
      }
      list.sort((p, q) => compareIds(p.src.id, q.src.id) || compareIds(p.dst.id, q.dst.id) ||
        compareIds(p.type, q.type));
      return list;
    }

    // Starting positions: where the node was in the last drawing, else next to a neighbour
    // that was drawn, else a spot in a disc picked by hashing its id.
    function placeNodes(list, previous) {
      const spread = 12 * Math.sqrt(list.length) + 30;
      let kept = 0;
      for (const n of list) {
        const old = previous.get(n.id);
        if (old) {
          n.x = old.x;
          n.y = old.y;
          kept++;
        }
      }
      for (const n of list) {
        if (previous.has(n.id)) continue;
        let anchor = null;
        for (const e of n.edges) {
          const other = e.src === n ? e.dst : e.src;
          if (previous.has(other.id)) {
            anchor = other;
            break;
          }
        }
        if (anchor) {
          const angle = 2 * Math.PI * unitHash(n.id, 3);
          n.x = anchor.x + Math.cos(angle) * (LINK_DISTANCE + anchor.r + n.r);
          n.y = anchor.y + Math.sin(angle) * (LINK_DISTANCE + anchor.r + n.r);
        } else {
          const p = seedPosition(n.id, spread);
          n.x = p[0];
          n.y = p[1];
        }
      }
      return kept;
    }

    function buildSprings(list, edgeList) {
      const pairs = new Map();
      for (const e of edgeList) {
        const lo = e.src.index < e.dst.index ? e.src : e.dst;
        const hi = lo === e.src ? e.dst : e.src;
        const key = lo.index * list.length + hi.index;
        const group = pairs.get(key);
        if (group) group.edges.push(e);
        else pairs.set(key, { a: lo, b: hi, edges: [e] });
      }
      const degree = new Array(list.length).fill(0);
      const springs = [];
      for (const group of pairs.values()) {
        const count = group.edges.length;
        group.edges.forEach((e, i) => {
          e.bend = (i - (count - 1) / 2) * CURVE_SPACING;
        });
        degree[group.a.index]++;
        degree[group.b.index]++;
        springs.push({ a: group.a, b: group.b, length: LINK_DISTANCE + group.a.r + group.b.r, strength: 1 });
      }
      for (const sp of springs) {
        // As in d3-force: springs between two hubs are weak, so dense parts don't collapse.
        sp.strength = 1 / Math.min(degree[sp.a.index], degree[sp.b.index]);
      }
      return springs;
    }

    function buildDom() {
      clear(edgeLayer);
      clear(nodeLayer);
      clear(labelLayer);
      nodeEls = new WeakMap();
      const edgeFrag = doc.createDocumentFragment();
      for (const e of edges) {
        e.el = s("g", { class: "egv-edge egv-e-" + e.typeKey }, edgeFrag);
        const verb = VERBS.get(e.type) || "\u2192";
        s("title", null, e.el).textContent = e.src.label + " " + verb + " " + e.dst.label;
        e.hit = s("path", { class: "egv-edge-hit" }, e.el);
        e.line = s("path", { class: "egv-edge-line" }, e.el);
        refreshEdge(e);
      }
      edgeLayer.appendChild(edgeFrag);

      // Heaviest first: they're the biggest, so smaller nodes paint on top of them, and Tab
      // reaches the nodes that matter most first.
      const order = nodes.slice().sort((a, b) => b.weight - a.weight || compareIds(a.id, b.id));
      const nodeFrag = doc.createDocumentFragment();
      const labelFrag = doc.createDocumentFragment();
      for (const n of order) {
        n.el = s("g", { class: "egv-node egv-t-" + n.typeKey, tabindex: 0, role: "button" }, nodeFrag);
        n.el.setAttribute("aria-pressed", "false");
        n.el.setAttribute("aria-label", n.label + ", " + n.typeName);
        s("title", null, n.el).textContent = n.label + " (" + n.typeName + ")";
        s("circle", { class: "egv-node-hit", r: r1(Math.max(n.r + 3, 9)) }, n.el);
        s("circle", { class: "egv-node-ring", r: r1(n.r + 5) }, n.el);
        s("circle", { class: "egv-node-dot", r: r1(n.r) }, n.el);
        nodeEls.set(n.el, n);
        n.labelEl = s("text", { class: "egv-label", x: 4, dy: "0.35em" }, labelFrag);
        setLabelText(n);
      }
      nodeLayer.appendChild(nodeFrag);
      labelLayer.appendChild(labelFrag);
    }

    function renderLegend() {
      clear(legendTypes);
      clear(legendEdges);
      const counts = new Map();
      for (const n of nodes) counts.set(n.typeKey, (counts.get(n.typeKey) || 0) + 1);
      for (const [type, name] of NODE_TYPES.concat([[OTHER, "Other"]])) {
        const count = counts.get(type);
        if (!count) continue;
        const item = h("li", "egv-legend-item egv-t-" + type, legendTypes);
        item.setAttribute("tabindex", "0");
        legendTypeOf.set(item, type);
        h("span", "egv-swatch", item).setAttribute("aria-hidden", "true");
        h("span", "egv-legend-name", item, name);
        h("span", "egv-legend-count", item, String(count));
      }
      const present = new Set(edges.map((e) => e.typeKey));
      const samples = [];
      if (edges.length) samples.push(["", "Arrows point the way an attacker moves"]);
      if (present.has("reused_across")) samples.push(["reused_across", "Dashed: the same password"]);
      if (present.has("runs_on")) samples.push(["runs_on", "Faint: runs on (not an attack step)"]);
      for (const [type, text] of samples) {
        const item = h("li", "egv-legend-edge", legendEdges);
        const sample = s("svg", { class: "egv-legend-line", width: 28, height: 10 }, item);
        sample.setAttribute("aria-hidden", "true");
        const g = s("g", { class: "egv-sample" + (type ? " egv-e-" + type : "") }, sample);
        s("path", { class: "egv-edge-line", d: "M1,5H27" }, g);
        h("span", "", item, text);
      }
    }

    function sameDrawing(list, edgeList) {
      if (list.length !== nodes.length || edgeList.length !== edges.length) return false;
      for (let i = 0; i < list.length; i++) {
        const a = list[i];
        const b = nodes[i];
        if (a.id !== b.id || a.type !== b.type || a.label !== b.label || a.weight !== b.weight) return false;
      }
      for (let i = 0; i < edgeList.length; i++) {
        const a = edgeList[i];
        const b = edges[i];
        if (a.src.id !== b.src.id || a.dst.id !== b.dst.id || a.type !== b.type) return false;
      }
      return true;
    }

    // --- public methods ---
    function setData(data) {
      if (destroyed) return;
      const previous = new Map();
      for (const n of nodes) previous.set(n.id, { x: n.x, y: n.y });
      const selectedId = selected ? selected.id : null;
      const oldHighlight = hlIds;

      const map = readNodes(data);
      const list = Array.from(map.values()).sort((a, b) => compareIds(a.id, b.id));
      list.forEach((n, i) => {
        n.index = i;
      });
      const edgeList = readEdges(data, map);
      // The same graph again (a page re-rendering, say): keep the drawing exactly as it is,
      // rather than shake a settled layout.
      if (sameDrawing(list, edgeList)) return;
      for (const e of edgeList) {
        e.src.edges.push(e);
        e.dst.edges.push(e);
      }
      const sameNodes = list.length === previous.size && list.every((n) => previous.has(n.id));

      // Drop the old drawing's state before building the new one.
      setTypeFocus(null);
      if (gesture) {
        try {
          svg.releasePointerCapture(gesture.id);
        } catch (err) {
          // Already released.
        }
        gesture = null;
        rootEl.classList.remove("egv--dragging", "egv--panning");
      }
      hovered = null;
      focused = null;
      selected = null;
      hlIds = [];
      hlNodes = [];
      hlEdges = [];

      nodes = list;
      edges = edgeList;
      byId = map;
      const springs = buildSprings(list, edgeList);
      const kept = placeNodes(list, previous);

      allLabels = list.length <= ALL_LABELS_MAX_NODES;
      list.filter((n) => n.weight >= AUTO_LABEL_WEIGHT)
        .sort((a, b) => b.weight - a.weight || compareIds(a.id, b.id))
        .slice(0, AUTO_LABEL_MAX)
        .forEach((n) => {
          n.auto = true;
        });

      buildDom();
      renderLegend();
      empty.hidden = list.length > 0;
      legend.hidden = list.length === 0;
      controls.hidden = list.length === 0;
      clearArea = null; // the legend's size follows the types drawn

      layout.nodes = list;
      layout.springs = springs;
      layout.alphaTarget = 0;
      layout.alphaDecay = list.length > LARGE_GRAPH_NODES ? ALPHA_DECAY_LARGE : ALPHA_DECAY;
      layout.alpha = !list.length ? 0 : kept * 2 < list.length ? 1 : 0.5; // gentler when most stay put
      if (list.length) {
        const start = now();
        while (layout.alpha >= ALPHA_MIN && now() - start < WARMUP_MS) tickLayout(layout);
      }
      positionsDirty = true;

      const keep = selectedId !== null ? map.get(selectedId) || null : null;
      if (keep) setSelected(keep);
      applyHighlight(oldHighlight.filter((id) => map.has(id))); // also sets every label's visibility
      followNode = followNode ? map.get(followNode.id) || null : null;

      if (!sameNodes) {
        cameraMode = hlNodes.length ? "frame" : "fit";
        if (!previous.size) snapCamera = true;
      }
      requestFrame();
    }

    function highlight(nodeIds) {
      if (destroyed) return;
      const list = Array.isArray(nodeIds) ? nodeIds : [];
      const ids = list.filter((id) => id !== null && id !== undefined).map(String);
      applyHighlight(ids);
      if (hlNodes.length) {
        cameraMode = "frame";
        requestFrame();
      }
    }

    function clearHighlight() {
      if (destroyed) return;
      applyHighlight([]);
      if (cameraMode === "frame") cameraMode = "manual";
    }

    function select(id) {
      if (destroyed) return false;
      const n = id === null || id === undefined ? null : byId.get(String(id)) || null;
      if (!n) {
        if (cameraMode === "follow" && followNode === selected) cameraMode = "manual";
        setSelected(null);
        return id === null || id === undefined;
      }
      // When the page answers a click with select(sameId), don't move the view under the pointer.
      const recentre = !(inCallback && selected === n);
      setSelected(n);
      if (recentre) follow(n, Math.max(cam.k, FOLLOW_MIN_SCALE));
      return true;
    }

    function fit() {
      if (destroyed) return;
      cameraMode = "fit";
      requestFrame();
    }

    function destroy() {
      if (destroyed) return;
      destroyed = true;
      if (frameId) global.cancelAnimationFrame(frameId);
      frameId = 0;
      if (gesture) {
        try {
          svg.releasePointerCapture(gesture.id);
        } catch (err) {
          // Already released.
        }
        gesture = null;
      }
      for (const [target, type, fn, opts] of listeners) target.removeEventListener(type, fn, opts);
      listeners.length = 0;
      if (resizeObserver) resizeObserver.disconnect();
      resizeObserver = null;
      if (rootEl.parentNode) rootEl.parentNode.removeChild(rootEl);
      nodes = [];
      edges = [];
      byId = new Map();
      layout.nodes = [];
      layout.springs = [];
      selected = hovered = focused = followNode = null;
      hlIds = [];
      hlNodes = [];
      hlEdges = [];
    }

    empty.hidden = false;
    legend.hidden = true;
    controls.hidden = true;
    return Object.freeze({ setData, highlight, clearHighlight, select, fit, destroy });
  }

  global.ExposureGraphView = Object.freeze({ create });
})(window);
