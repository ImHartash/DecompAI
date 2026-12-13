"use strict";

// Bounded breadth-first traversal. API nodes are leaves: sharing an import does
// not establish a call chain between otherwise unrelated functions.
function selectCallGraph(graph, root, depth, includeApis, whole = false, limit = 120) {
  const nodes = new Map(graph.nodes.filter(n => includeApis || n.kind !== "api").map(n => [n.id, n]));
  const edges = graph.edges.filter(e => nodes.has(e.source) && nodes.has(e.target));
  const adjacent = new Map([...nodes.keys()].map(id => [id, []]));
  for (const e of edges) {
    adjacent.get(e.source).push(e.target);
    adjacent.get(e.target).push(e.source);
  }
  const levels = new Map();
  function visit(seed) {
    if (!nodes.has(seed) || levels.has(seed)) return;
    const queue = [seed];
    levels.set(seed, 0);
    for (let i = 0; i < queue.length; i++) {
      const id = queue[i], level = levels.get(id);
      if ((!whole && level >= depth) || nodes.get(id).kind === "api") continue;
      for (const next of adjacent.get(id)) {
        if (!levels.has(next)) { levels.set(next, level + 1); queue.push(next); }
      }
    }
  }
  visit(root);
  if (whole) for (const id of nodes.keys()) visit(id);
  const selected = [...levels.keys()].slice(0, limit);
  const visible = new Set(selected);
  const visibleEdges = edges.filter(e => visible.has(e.source) && visible.has(e.target));
  return {nodes: selected.map(id => nodes.get(id)), levels,
    edges: visibleEdges.slice(0, 400), totalNodes: levels.size,
    omittedEdges: visibleEdges.length > 400};
}

// Select suspicious functions across all components before applying display caps.
// Context is opt-in per function; shared APIs remain leaves, never bridges.
function selectSuspiciousCallGraph(graph, root, depth, includeApis, expanded = new Set(), limit = 120) {
  const nodes = new Map(graph.nodes.filter(n => includeApis || n.kind !== "api").map(n => [n.id, n]));
  const seeds = [...nodes.values()].filter(n => n.kind === "suspicious");
  const edges = graph.edges.filter(e => nodes.has(e.source) && nodes.has(e.target));
  const adjacent = new Map([...nodes.keys()].map(id => [id, []]));
  for (const edge of edges) {
    adjacent.get(edge.source).push(edge.target);
    adjacent.get(edge.target).push(edge.source);
  }
  const levels = new Map(seeds.map(n => [n.id, 0]));
  const selectedContext = [];
  for (const seed of seeds.filter(n => expanded.has(n.id))) {
    const distances = new Map([[seed.id, 0]]), queue = [seed.id];
    for (let i = 0; i < queue.length; i++) {
      const id = queue[i], level = distances.get(id);
      if (level >= depth || nodes.get(id).kind === "api") continue;
      for (const next of adjacent.get(id)) {
        if (distances.has(next)) continue;
        distances.set(next, level + 1);
        queue.push(next);
      }
    }
    for (const [id, level] of distances) {
      levels.set(id, Math.min(levels.get(id) ?? Infinity, level));
      if (seed.id === root) selectedContext.push(id);
    }
  }
  // Keep the selected function and its requested context visible even in a large report.
  const order = new Set([...(levels.has(root) ? [root] : []), ...selectedContext, ...levels.keys()]);
  const selected = [...order].slice(0, limit), visible = new Set(selected);
  const visibleEdges = edges.filter(e => visible.has(e.source) && visible.has(e.target));
  return {nodes: selected.map(id => nodes.get(id)), levels,
    edges: visibleEdges.slice(0, 400), totalNodes: levels.size,
    totalSuspicious: seeds.length, omittedEdges: visibleEdges.length > 400};
}


function renderCallGraph(parent, deep, findings) {
  const panel = byId("call-graph-template").content.firstElementChild.cloneNode(true);
  parent.append(panel);
  const get = selector => panel.querySelector(selector);
  const graph = deep.call_graph;
  const resolved = graph?.mode === "resolved";
  const roots = (graph?.nodes || []).filter(node => node.kind !== "api")
    .sort((a, b) => Number(b.kind === "suspicious") - Number(a.kind === "suspicious") || a.rva - b.rva);
  const message = get(".graph-message");
  if (resolved) {
    get("#graph-title").textContent = "Граф восстановленных вызовов";
    get("select").setAttribute("aria-label", "Вызывающая функция");
    get(".graph-key .suspicious").parentElement.hidden = true;
  }
  if (!roots.length) {
    for (const selector of [".graph-picker", ".graph-controls", ".graph-search-results", ".graph-stats", ".graph-hint", ".graph-tools", ".graph-viewport", ".graph-inspector"]) get(selector).hidden = true;
    message.hidden = false;
    message.textContent = graph ? (resolved
      ? "Ghidra не восстановила ни одной связи вызова в доступном коде."
      : "В этом отчёте нет графа подозрительных вызовов. Повторите углублённый анализ.")
      : "Для этого отчёта граф недоступен. Повторите углублённый анализ.";
    return;
  }
  if (resolved || deep.status === "partial") {
    message.hidden = false;
    message.textContent = [deep.status === "partial" ? "Анализ завершён частично." : "",
      resolved ? "Локальных признаков в функциях не найдено. Показаны вызовы, которые Ghidra разрешила статически." : ""].filter(Boolean).join(" ");
  }

  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  const rules = new Map(findings.map(f => [f.id, f]));
  const picker = get(".graph-picker select");
  const mode = get(".graph-mode"), depth = get(".graph-depth"), apis = get(".graph-apis");
  const suspiciousOnly = get(".graph-suspicious"), collapse = get(".graph-collapse");
  const expanded = new Set();
  let unfilteredRoot;
  const stats = get(".graph-stats");
  const availableRoots = () => roots.filter(n => !suspiciousOnly.checked || n.kind === "suspicious");
  function populatePicker(preferred) {
    picker.replaceChildren();
    for (const node of availableRoots()) picker.add(new Option((node.kind === "suspicious" ? "● " : "") + node.name + " · RVA " + hex(node.rva), node.id));
    if (availableRoots().some(n => n.id === preferred)) picker.value = preferred;
    picker.disabled = !picker.options.length;
  }
  populatePicker();
  const canvas = get(".graph-canvas");
  const drawing = get(".graph-drawing");
  const viewport = get(".graph-viewport");
  const pages = get(".graph-pages");
  const inspector = get(".graph-inspector");
  const width = 900, nodeWidth = 238, nodeHeight = 58, pageSize = 5;
  let page = 0;

  function svg(tag, attrs, text) {
    const item = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [key, value] of Object.entries(attrs)) item.setAttribute(key, value);
    if (text !== undefined) item.textContent = text;
    return item;
  }
  function address(node) {
    return node.kind === "api" ? node.library : "RVA " + hex(node.rva);
  }
  function inspect(node, edge, card, line) {
    for (const item of drawing.querySelectorAll("[aria-pressed]")) item.setAttribute("aria-pressed", String(item === card));
    drawing.querySelector(".graph-edge.selected")?.classList.remove("selected");
    line?.classList.add("selected");
    inspector.replaceChildren(element("strong", node.name), element("code", address(node)));
    if (node.reason) inspector.append(element("p", node.reason));
    const record = (deep.functions || []).find(fn => fn.rva === node.rva);
    if (record?.unresolved_calls) inspector.append(element("p", "Неразрешённых вызовов в функции: " + record.unresolved_calls));
    if (record?.calls_truncated) inspector.append(element("p", "Обход вызовов этой функции ограничен лимитом."));
    if (node.exported === false) inspector.append(element("p", "Цель вне первоначальной выборки. Код можно запросить отдельно по RVA."));
    if (edge) {
      const direction = edge.source === edge.target ? "Рекурсивный вызов"
        : nodes.get(edge.source).name + " → " + nodes.get(edge.target).name;
      inspector.append(element("p", direction + " · RVA инструкций вызова: " + edge.sites.map(hex).join(", ")));
    }
    for (const id of node.finding_ids || []) {
      const finding = rules.get(id);
      if (!finding) continue;
      const link = element("button", finding.rule + " →", "proof-link");
      link.title = finding.description;
      link.onclick = () => jumpToFinding(id);
      inspector.append(link);
    }
    const fn = node.kind !== "api" && byId("ghidra-fn-" + node.rva);
    if (fn) {
      const link = element("button", "Открыть код функции →", "proof-link");
      link.onclick = () => {
        fn.open = true;
        fn.querySelector("summary").focus();
        fn.scrollIntoView({block: "center"});
      };
      inspector.append(link);
    }
    if (suspiciousOnly.checked && node.kind === "suspicious") {
      const link = element("button", expanded.has(node.id) ? "Свернуть окружение" : "Развернуть окружение", "proof-link graph-expand");
      link.setAttribute("aria-expanded", String(expanded.has(node.id)));
      link.onclick = () => {
        if (expanded.has(node.id)) expanded.delete(node.id); else expanded.add(node.id);
        picker.value = node.id;
        draw();
        inspector.querySelector(".graph-expand")?.focus();
      };
      inspector.append(link);
    }
    if (node.kind !== "api" && (node.id !== picker.value || suspiciousOnly.checked)) {
      const link = element("button", "Показать связи функции →", "proof-link");
      link.onclick = () => {
        if (suspiciousOnly.checked) {
          suspiciousOnly.checked = false;
          expanded.clear();
          populatePicker(node.id);
          refreshSearch();
          mode.value = "network";
        }
        picker.value = node.id; picker.onchange(); picker.focus();
      };
      inspector.append(link);
    }
    mountFunctionRequest(inspector, node);
  }

  function drawNode(node, x, y, edge, line) {
    const card = svg("g", {class: "graph-node " + node.kind, transform: "translate(" + x + " " + y + ")",
      role: "button", tabindex: "0", "aria-pressed": "false", "aria-label": node.name + " · " + address(node)});
    const short = text => text.length > 27 ? text.slice(0, 26) + "…" : text;
    card.append(svg("title", {}, node.name + " · " + address(node)),
      svg("rect", {width: nodeWidth, height: nodeHeight, rx: 5}),
      svg("text", {x: 12, y: 25}, short(node.name)),
      svg("text", {x: 12, y: 44, class: "node-address"}, short(address(node)) + (edge?.supports_match ? " · признак" : "")));
    card.onclick = () => inspect(node, edge, card, line);
    card.onkeydown = event => {
      if (event.key === "Enter" || event.key === " ") { event.preventDefault(); card.onclick(); }
    };
    drawing.append(card);
    return card;
  }
  function drawLocal() {
    const root = nodes.get(picker.value);
    const incoming = [], outgoing = [];
    let recursion = null;
    for (const edge of graph.edges) {
      if (!apis.checked && nodes.get(edge.target)?.kind === "api") continue;
      if (edge.source === root.id && edge.target === root.id) recursion = edge;
      else if (edge.source === root.id) outgoing.push(edge);
      else if (edge.target === root.id) incoming.push(edge);
    }
    // Show evidence APIs and other matched functions before ordinary internal callees.
    const rank = {api: 0, suspicious: 1, context: 2};
    for (const [edges, end] of [[incoming, "source"], [outgoing, "target"]]) {
      edges.sort((a, b) => Number(!!b.supports_match) - Number(!!a.supports_match)
        || rank[nodes.get(a[end]).kind] - rank[nodes.get(b[end]).kind] || a.sites[0] - b.sites[0]);
    }
    stats.textContent = "Прямые связи: входящих " + incoming.length + ", исходящих " + outgoing.length + (recursion ? ", рекурсия" : "");
    const count = Math.ceil(Math.max(incoming.length, outgoing.length) / pageSize);
    const slice = edges => edges.slice(page * pageSize, (page + 1) * pageSize);
    const left = slice(incoming), right = slice(outgoing);
    const height = 146 + 78 * (Math.max(1, left.length, right.length) - 1) + (recursion ? 28 : 0);
    const centerY = (height + 30) / 2;
    const columns = [18, (width - nodeWidth) / 2, width - nodeWidth - 18];
    canvas.setAttribute("viewBox", "0 0 " + width + " " + height);
    drawing.replaceChildren();
    const headers = ["Вызывающие · " + incoming.length, "Выбранная функция", "Цели вызовов · " + outgoing.length];
    headers.forEach((text, i) => drawing.append(svg("text", {x: columns[i], y: 24, class: "graph-column"}, text)));
    function path(d) {
      const line = svg("path", {class: "graph-edge", d, "marker-end": "url(#call-arrow)"});
      drawing.append(line);
      return line;
    }
    function side(edges, isLeft) {
      edges.forEach((edge, index) => {
        const y = centerY + (index - (edges.length - 1) / 2) * 78;
        const x1 = columns[isLeft ? 0 : 1] + nodeWidth, x2 = columns[isLeft ? 1 : 2] - 2;
        const y1 = isLeft ? y : centerY, y2 = isLeft ? centerY : y;
        const mid = (x1 + x2) / 2;
        const line = path("M " + x1 + " " + y1 + " C " + mid + " " + y1 + " " + mid + " " + y2 + " " + x2 + " " + y2);
        drawNode(nodes.get(isLeft ? edge.source : edge.target), columns[isLeft ? 0 : 2], y - nodeHeight / 2, edge, line);
      });
    }
    side(left, true);
    side(right, false);
    let loop;
    if (recursion) {
      const top = centerY - nodeHeight / 2;
      loop = path("M 486 " + top + " v -18 h -72 v 16");
    }
    const card = drawNode(root, columns[1], centerY - nodeHeight / 2, recursion, loop);
    inspect(root, recursion, card, loop);
    pages.hidden = count <= 1;
    pages.querySelector("span").textContent = "Связи · страница " + (page + 1) + " из " + count;
    get(".page-prev").disabled = page === 0;
    get(".page-next").disabled = page + 1 >= count;
  }

  function drawNetwork() {
    const view = suspiciousOnly.checked
      ? selectSuspiciousCallGraph(graph, picker.value, Number(depth.value), apis.checked, expanded)
      : selectCallGraph(graph, picker.value, Number(depth.value), apis.checked, mode.value === "all");
    drawing.replaceChildren();
    pages.hidden = true;
    viewport.hidden = inspector.hidden = !view.nodes.length;
    if (!view.nodes.length) {
      inspector.replaceChildren();
      stats.textContent = "В этом графе нет подозрительных узлов. Отключите фильтр, чтобы посмотреть восстановленные вызовы.";
      return;
    }
    const columns = new Map(), positions = new Map();
    for (const node of view.nodes) {
      const level = view.levels.get(node.id);
      if (!columns.has(level)) columns.set(level, []);
      columns.get(level).push(node);
    }
    const rows = Math.max(1, ...[...columns.values()].map(col => col.length));
    const height = rows * 84 + 70;
    const width = Math.max(600, columns.size * 310 + 60);
    canvas.setAttribute("viewBox", `0 0 ${width} ${height}`);
    for (const [column, [level, list]] of [...columns].sort((a, b) => a[0] - b[0]).entries()) {
      const x = 30 + column * 310;
      drawing.append(svg("text", {x, y: 22, class: "graph-column"}, "Расстояние · " + level));
      list.forEach((node, i) => positions.set(node.id, {x, y: 45 + (i + (rows - list.length) / 2) * 84}));
    }
    for (const edge of view.edges) {
      const a = positions.get(edge.source), b = positions.get(edge.target);
      const forward = b.x > a.x;
      const x1 = a.x + (forward ? nodeWidth : 0), x2 = b.x + (forward ? 0 : nodeWidth);
      const y1 = a.y + nodeHeight / 2, y2 = b.y + nodeHeight / 2;
      let d;
      if (edge.source === edge.target) d = `M ${a.x + 150} ${a.y} v -18 h -70 v 18`;
      else if (a.x === b.x) d = `M ${a.x + nodeWidth} ${y1} C ${a.x + nodeWidth + 50} ${y1} ${b.x + nodeWidth + 50} ${y2} ${b.x + nodeWidth} ${y2}`;
      else d = `M ${x1} ${y1} C ${x1 + (forward ? 42 : -42)} ${y1} ${x2 + (forward ? -42 : 42)} ${y2} ${x2} ${y2}`;
      const line = svg("path", {class: "graph-edge" + (edge.supports_match ? " supporting" : ""), d,
        "marker-end": "url(#call-arrow)", tabindex: "0", role: "button",
        "aria-label": nodes.get(edge.source).name + " → " + nodes.get(edge.target).name + " · вызовов: " + edge.sites.length});
      line.append(svg("title", {}, line.getAttribute("aria-label")));
      line.onclick = () => inspect(nodes.get(edge.target), edge, null, line);
      line.onkeydown = event => {
        if (event.key === "Enter" || event.key === " ") { event.preventDefault(); line.onclick(); }
      };
      drawing.append(line);
    }
    let rootCard;
    for (const node of view.nodes) {
      const {x, y} = positions.get(node.id);
      const card = drawNode(node, x, y);
      if (node.id === picker.value) rootCard = card;
    }
    inspect(nodes.get(picker.value), null, rootCard);
    stats.textContent = (suspiciousOnly.checked
      ? `Подозрительных функций: ${view.totalSuspicious}. Развёрнуто окружений: ${expanded.size} (глубина ${depth.value}). ` : "")
      + `Показано узлов: ${view.nodes.length} из ${view.totalNodes}; рёбер: ${view.edges.length}. `
      + `В отчёте: ${graph.nodes.length} узлов, ${graph.edges.length} рёбер.`
      + (view.totalNodes > view.nodes.length || view.omittedEdges ? " Достигнут лимит отображения (120 узлов / 400 рёбер); выберите функцию или уменьшите глубину." : "")
      + (deep.unresolved_calls ? " Неразрешённых вызовов: " + deep.unresolved_calls + "." : "");
  }
  function draw() {
    mode.disabled = suspiciousOnly.checked;
    depth.disabled = !suspiciousOnly.checked && mode.value !== "network";
    collapse.hidden = !suspiciousOnly.checked;
    collapse.disabled = !expanded.size;
    viewport.hidden = inspector.hidden = false;
    if (!suspiciousOnly.checked && mode.value === "local") drawLocal(); else drawNetwork();
  }
  for (const control of [mode, depth, apis]) control.onchange = () => { page = 0; draw(); };
  function refreshSearch() {
    const query = get(".graph-search").value.trim().toLowerCase();
    const matches = availableRoots().filter(n => (n.name + " " + hex(n.rva)).toLowerCase().includes(query));
    const results = get(".graph-search-results");
    results.replaceChildren();
    results.hidden = !query;
    if (query && !matches.length) results.append(element("span", "Функции не найдены"));
    for (const node of matches.slice(0, 20)) {
      const button = element("button", node.name + " · " + hex(node.rva));
      button.onclick = () => { picker.value = node.id; picker.onchange(); };
      results.append(button);
    }
    if (matches.length > 20) results.append(element("span", "Показаны первые 20 результатов; уточните запрос."));
  }
  get(".graph-search").oninput = refreshSearch;
  suspiciousOnly.onchange = () => {
    if (suspiciousOnly.checked) unfilteredRoot = picker.value;
    else expanded.clear();
    populatePicker(suspiciousOnly.checked ? picker.value : unfilteredRoot);
    refreshSearch();
    page = 0;
    draw();
  };
  collapse.onclick = () => { expanded.clear(); draw(); };
  picker.onchange = () => { page = 0; draw(); };
  get(".page-prev").onclick = () => { page--; draw(); };
  get(".page-next").onclick = () => { page++; draw(); };
  function zoom(factor) {
    const old = canvas.getBoundingClientRect().width;
    const size = Math.max(300, Math.min(3000, old * factor));
    const x = (viewport.scrollLeft + viewport.clientWidth / 2) / old;
    const y = (viewport.scrollTop + viewport.clientHeight / 2) / old;
    canvas.classList.remove("graph-auto");
    canvas.setAttribute("width", size);
    viewport.scrollTo(x * size - viewport.clientWidth / 2, y * size - viewport.clientHeight / 2);
  }
  get(".zoom-in").onclick = () => zoom(1.25);
  get(".zoom-out").onclick = () => zoom(0.8);
  get(".zoom-fit").onclick = () => {
    canvas.classList.remove("graph-auto");
    const box = canvas.viewBox.baseVal;
    canvas.setAttribute("width", Math.min(viewport.clientWidth, 480 * box.width / box.height));
    viewport.scrollTo(0, 0);
  };
  let drag = null;
  viewport.onpointerdown = e => {
    if (e.pointerType !== "mouse" || e.button !== 0 || e.target.closest(".graph-node, .graph-edge")) return;
    drag = {x: e.clientX, y: e.clientY, left: viewport.scrollLeft, top: viewport.scrollTop};
    viewport.setPointerCapture(e.pointerId);
  };
  viewport.onpointermove = e => {
    if (drag) viewport.scrollTo(drag.left + drag.x - e.clientX, drag.top + drag.y - e.clientY);
  };
  viewport.onlostpointercapture = () => { drag = null; };
  canvas.classList.add("graph-auto");
  draw();
  viewport.scrollLeft = (viewport.scrollWidth - viewport.clientWidth) / 2;
}
