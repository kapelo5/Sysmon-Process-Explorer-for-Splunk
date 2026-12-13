// Sysmon process graph (dendrogram) for the Classic dashboard process_graph.xml.
// Shows the ancestors + descendants of the process in token guid; click a node -> tokens sel/proc for the side panel.
// Red arrows = Sysmon EventID 8 (CreateRemoteThread) source -> target, when both processes are in the graph.
// Labels come from untrusted event data: only ever set via textContent, never innerHTML.
(function () {
  var MAX_ROWS = 20000; // must match "head" in the tree search

  function base(p) { return (p || '?').split(/[\\/]/).pop(); }

  // rows: objects with ProcessGuid, ParentProcessGuid, Image, ParentImage, ProcessId, ParentProcessId, CommandLine
  // focus: ProcessGuid; keeps it + its ancestors + its parent's whole subtree (siblings too). Everything when empty.
  // expanded: parent GUIDs whose "+" was clicked: all their direct children are kept too (in click order).
  // n.hidden = number of its own children that aren't drawn (all are in the loaded rows: they started after it).
  // n.more = the node may have hidden siblings: its parent has undrawn children, or the parent is synthetic
  // (started before the window, so older children were never loaded).
  function build(rows, focus, expanded) {
    expanded = expanded || {};
    var nodes = {}, g;
    rows.forEach(function (r) {
      if (!r.ProcessGuid) return;
      nodes[r.ProcessGuid] = {
        guid: r.ProcessGuid, parent: r.ParentProcessGuid !== r.ProcessGuid ? r.ParentProcessGuid : null,
        label: base(r.Image) + ' (' + r.ProcessId + ')', children: [], synthetic: false
      };
    });
    // Parent started before the time window: draw it from the child's Parent* fields (orange root).
    rows.forEach(function (r) {
      var p = r.ParentProcessGuid;
      if (p && p !== r.ProcessGuid && !nodes[p]) {
        nodes[p] = { guid: p, parent: null, label: base(r.ParentImage) + ' (' + r.ParentProcessId + ')', children: [], synthetic: true };
      }
    });
    for (g in nodes) { var n = nodes[g]; if (n.parent && nodes[n.parent]) nodes[n.parent].children.push(n); }

    var keep = null;
    if (focus) {
      keep = {};
      var f = nodes[focus];
      if (f) {
        f.match = true;
        for (var a = f, seen = {}; a && !seen[a.guid]; a = nodes[a.parent]) { seen[a.guid] = 1; keep[a.guid] = 1; }
        // Whole subtree of the parent: the focus's siblings (what else the parent ran) and everyone's children.
        (function down(x, s) { if (s[x.guid]) return; s[x.guid] = 1; keep[x.guid] = 1; x.children.forEach(function (c) { down(c, s); }); })(nodes[f.parent] || f, {});
      }
      for (g in expanded) if (keep[g] && nodes[g]) nodes[g].children.forEach(function (c) { keep[c.guid] = 1; });
    }
    var roots = [];
    for (g in nodes) {
      if (keep && !keep[g]) continue;
      nodes[g].kids = nodes[g].children.filter(function (c) { return !keep || keep[c.guid]; });
      var par = nodes[nodes[g].parent];
      nodes[g].hidden = keep ? nodes[g].children.filter(function (c) { return !keep[c.guid]; }).length : 0;
      nodes[g].more = !!par && (!keep || keep[par.guid]) && !expanded[par.guid] &&
        (par.synthetic || par.children.some(function (c) { return keep && !keep[c.guid]; }));
      if (!nodes[g].parent || !nodes[nodes[g].parent] || (keep && !keep[nodes[g].parent])) roots.push(nodes[g]);
    }
    return roots;
  }

  // Tidy dendrogram: leaves get consecutive columns, a parent sits over the middle of its children.
  function layout(roots) {
    var col = 0, depthMax = 0, out = [], seen = {};
    function walk(n, d) {
      if (seen[n.guid]) return null; seen[n.guid] = 1; // guard against bad data loops
      n.depth = d; depthMax = Math.max(depthMax, d);
      var xs = n.kids.map(function (c) { return walk(c, d + 1); }).filter(function (x) { return x !== null; });
      n.col = xs.length ? (xs[0] + xs[xs.length - 1]) / 2 : col++;
      out.push(n);
      return n.col;
    }
    roots.forEach(function (r) { walk(r, 0); });
    return { nodes: out, cols: col, depth: depthMax };
  }

  if (typeof module !== 'undefined' && typeof define !== 'function') { module.exports = { build: build, layout: layout }; return; }

  require(['splunkjs/mvc', 'splunkjs/mvc/searchmanager', 'splunkjs/mvc/simplexml/ready!'], function (mvc, SearchManager) {
    var tokens = mvc.Components.get('default'), submitted = mvc.Components.get('submitted');
    var results = mvc.Components.get('tree_search').data('results', { count: 0 });
    var inj = mvc.Components.get('inj_search').data('results', { count: 0 });
    var el = document.getElementById('ptree'), rows = [], injRows = [];
    // "+" = lazy sibling search: only runs when clicked. Results are merged into sibRows (dedup happens in build by GUID).
    var expanded = {}, sibRows = [], pending = null, sibErr = '', SIB_DAYS = 7, SIB_MAX = 5000;
    var sib = new SearchManager({ id: 'sib_search', autostart: false, preview: false, cache: false });
    var sibRes = sib.data('results', { count: 0 });
    function loadSiblings(parentGuid) {
      var host = tokens.get('host'), e = parseInt(tokens.get('e'), 10), l = parseInt(tokens.get('l'), 10);
      expanded[parentGuid] = 1; // children already in the loaded rows show at once; older ones come from the search
      // These values go into SPL: GUID and host must have their exact shape, times must be numbers.
      if (!/^\{[0-9a-fA-F-]+\}$/.test(parentGuid) || !/^[A-Za-z0-9._-]+$/.test(host || '') || isNaN(e) || isNaN(l)) {
        sibErr = 'sibling search skipped: unexpected GUID/host/time value'; render(); return;
      }
      pending = parentGuid; sibErr = ''; render();
      sib.settings.set({ earliest_time: String(e - (SIB_DAYS - 1) * 86400), latest_time: String(l),
        search: 'search `sysmon_index` host="' + host + '" EventID=1 ParentProcessGuid="' + parentGuid + '" | head ' + SIB_MAX +
          ' | table ProcessGuid ParentProcessGuid Image ParentImage ProcessId ParentProcessId CommandLine' });
      sib.startSearch();
    }
    sibRes.on('data', function () { sibRows = sibRows.concat(objs(sibRes.data())); render(); });
    sib.on('search:done', function () { pending = null; render(); });
    sib.on('search:fail search:error', function () { pending = null; sibErr = 'sibling search failed'; render(); });
    var NS = 'http://www.w3.org/2000/svg', CW = 220, RH = 34, PAD = 30; // CW = step per generation (left->right), RH = row height

    function mk(tag, attrs, parent) {
      var e = document.createElementNS(NS, tag);
      for (var k in attrs) e.setAttribute(k, attrs[k]);
      parent.appendChild(e); return e;
    }
    function setTok(k, v) { tokens.set(k, v); submitted.set(k, v); }

    // Zoom/pan through the svg viewBox. view = top-left corner in graph units + scale; null = default (focus centred, 100%).
    // Kept across re-renders (clicking a node re-renders), only Reset clears it.
    var view = null, svg = null, home = [0, 0], drag = null, dragged = false;
    function applyView() {
      if (!svg || !svg.clientWidth) return; // hidden (Timeline tab): applied again when the Graph tab shows
      if (!view) view = { x: home[0] - svg.clientWidth / 2, y: home[1] - svg.clientHeight / 2, s: 1 };
      svg.setAttribute('viewBox', [view.x, view.y, svg.clientWidth / view.s, svg.clientHeight / view.s].join(' '));
    }
    function zoom(k, ox, oy) { // ox/oy = screen point (px from svg corner) that stays put
      var s2 = Math.min(4, Math.max(0.1, view.s * k));
      view.x += ox / view.s - ox / s2; view.y += oy / view.s - oy / s2; view.s = s2; applyView();
    }
    window.addEventListener('mousemove', function (e) {
      if (!drag) return;
      var dx = e.clientX - drag.cx, dy = e.clientY - drag.cy;
      if (Math.abs(dx) + Math.abs(dy) > 3) dragged = true;
      view.x = drag.x - dx / view.s; view.y = drag.y - dy / view.s; applyView();
    });
    window.addEventListener('mouseup', function () { drag = null; });
    function button(label, title, fn, parent) {
      var b = document.createElement('button');
      b.className = 'btn btn-default'; b.textContent = label; b.title = title; b.style.marginRight = '4px';
      b.addEventListener('click', fn); parent.appendChild(b);
    }

    function render() {
      el.textContent = '';
      var focus = tokens.get('guid'), lay = layout(build(rows.concat(sibRows), focus, expanded));
      // Token tree = quoted GUIDs of the drawn processes, for the Timeline tab. Only GUID-shaped values: they go into SPL.
      var tree = lay.nodes.map(function (n) { return n.guid; }).filter(function (g) { return /^\{[0-9a-fA-F-]+\}$/.test(g); })
        .map(function (g) { return '"' + g + '"'; }).join(',');
      if (tree && tree !== tokens.get('tree')) setTok('tree', tree);
      var info = document.createElement('div');
      info.style.cssText = 'margin:4px 0;color:#999';
      info.textContent = lay.nodes.length + ' processes' + (rows.length >= MAX_ROWS ? ' (row limit ' + MAX_ROWS + ' hit: the graph may be incomplete)' : '') + '.';
      el.appendChild(info);
      if (!lay.nodes.length) { svg = null; return; }
      var bar = document.createElement('div'); bar.style.margin = '4px 0'; el.appendChild(bar);
      button('+', 'Zoom in (or mouse wheel)', function () { zoom(1.25, svg.clientWidth / 2, svg.clientHeight / 2); }, bar);
      button('\u2212', 'Zoom out (or mouse wheel)', function () { zoom(0.8, svg.clientWidth / 2, svg.clientHeight / 2); }, bar);
      button('Reset', 'Back to the opened process at 100%', function () { view = null; applyView(); }, bar);
      var hint = document.createElement('span'); hint.style.color = '#999'; hint.textContent = ' wheel = zoom, drag = move'; bar.appendChild(hint);
      svg = mk('svg', { width: '100%', style: 'height:75vh;background:#111;cursor:grab;display:block' }, el);
      svg.addEventListener('wheel', function (e) {
        e.preventDefault(); // otherwise the page scrolls too
        var r = svg.getBoundingClientRect();
        zoom(e.deltaY < 0 ? 1.15 : 1 / 1.15, e.clientX - r.left, e.clientY - r.top);
      }, { passive: false });
      svg.addEventListener('mousedown', function (e) { drag = { cx: e.clientX, cy: e.clientY, x: view.x, y: view.y }; dragged = false; e.preventDefault(); });
      var mkr = mk('marker', { id: 'injarrow', viewBox: '0 0 10 10', refX: 10, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto' }, mk('defs', {}, svg));
      mk('path', { d: 'M0,0 L10,5 L0,10 z', fill: '#e5413b' }, mkr);
      var pos = function (n) { return [PAD + n.depth * CW, PAD + n.col * RH + RH / 2]; };
      lay.nodes.forEach(function (n) {
        var p = pos(n);
        n.kids.forEach(function (c) {
          if (c.col === undefined) return;
          var q = pos(c), mx = (p[0] + q[0]) / 2;
          mk('path', { d: 'M' + p[0] + ',' + p[1] + ' C' + mx + ',' + p[1] + ' ' + mx + ',' + q[1] + ' ' + q[0] + ',' + q[1], fill: 'none', stroke: '#5a7d9a' }, svg);
        });
      });
      var at = {}; lay.nodes.forEach(function (n) { at[n.guid] = pos(n); });
      var shown = 0;
      injRows.forEach(function (r) {
        var a = at[r.SourceProcessGuid], b = at[r.TargetProcessGuid];
        if (!a || !b || a === b) return;
        shown++;
        // Curve to the side so it doesn't hide the parent->child line; stop 10px short of the target dot.
        var dx = b[0] - a[0], dy = b[1] - a[1], len = Math.sqrt(dx * dx + dy * dy) || 1, bend = Math.max(30, len * 0.3);
        var cx = (a[0] + b[0]) / 2 - dy / len * bend, cy = (a[1] + b[1]) / 2 + dx / len * bend;
        var ex = b[0] - cx, ey = b[1] - cy, el2 = Math.sqrt(ex * ex + ey * ey) || 1;
        var path = mk('path', { d: 'M' + a[0] + ',' + a[1] + ' Q' + cx + ',' + cy + ' ' + (b[0] - ex / el2 * 10) + ',' + (b[1] - ey / el2 * 10),
          fill: 'none', stroke: '#e5413b', 'stroke-width': 2, 'marker-end': 'url(#injarrow)' }, svg);
        mk('title', {}, path).textContent = 'CreateRemoteThread x' + r.count + '\n' + r.SourceImage + ' -> ' + r.TargetImage;
      });
      if (shown) info.textContent += ' ' + shown + ' injection arrow(s).';
      if (pending) info.textContent += ' Searching siblings (-' + SIB_DAYS + 'd)...';
      if (sibErr) info.textContent += ' ' + sibErr + '.';
      var sel = tokens.get('sel');
      lay.nodes.forEach(function (n) {
        var p = pos(n), gEl = mk('g', { style: 'cursor:pointer' }, svg);
        mk('circle', { cx: p[0], cy: p[1], r: 7, fill: n.synthetic ? '#f58f39' : n.match ? '#f8be34' : '#5ce1f8',
          stroke: n.guid === sel ? '#fff' : 'none', 'stroke-width': 3 }, gEl);
        var t = mk('text', { x: p[0] + 12, y: p[1] + 4, 'text-anchor': 'start', fill: '#eee', 'font-size': 12 }, gEl);
        t.textContent = n.label.length > 24 ? n.label.slice(0, 23) + '…' : n.label;
        mk('title', {}, gEl).textContent = n.label + '\n' + n.guid;
        if (n.guid === focus) home = p;
        if (n.guid === focus && !sel) { setTok('proc', n.label); setTok('sel', n.guid); sel = n.guid; }
        gEl.addEventListener('click', function () { if (dragged) return; setTok('proc', n.label); setTok('sel', n.guid); render(); });
        // Buttons right after the label (text width is 0 while the tab is hidden, so estimate then).
        var bx = p[0] + 18 + (t.getComputedTextLength() || t.textContent.length * 7);
        function badge(text, w, tip, fn) {
          var b = mk('g', { style: 'cursor:pointer' }, svg);
          mk('rect', { x: bx, y: p[1] - 8, width: w, height: 16, rx: 3, fill: '#333', stroke: '#888' }, b);
          mk('text', { x: bx + w / 2, y: p[1] + 4, 'text-anchor': 'middle', fill: '#eee', 'font-size': 12 }, b).textContent = text;
          mk('title', {}, b).textContent = tip;
          b.addEventListener('click', function () { if (!dragged) fn(); });
          bx += w + 4;
        }
        if (n.more) badge(pending === n.parent ? '\u2026' : '+', 16, 'Load siblings: every process the same parent started (-' + SIB_DAYS + 'd .. window end)',
          function () { if (!pending) loadSiblings(n.parent); });
        // Children are already loaded (they started after this process), so no search: just draw them.
        if (n.hidden) badge('\u25b8' + n.hidden, 10 + 7 * String(n.hidden).length, 'Show ' + n.hidden + ' child process(es)',
          function () { expanded[n.guid] = 1; render(); });
      });
      applyView();
    }

    function objs(d) { return (d && d.rows ? d.rows : []).map(function (r) { var o = {}; d.fields.forEach(function (f, i) { o[f] = r[i]; }); return o; }); }
    results.on('data', function () { rows = objs(results.data()); render(); });
    inj.on('data', function () { injRows = objs(inj.data()); render(); });
    tokens.on('change:tab_graph', function () { setTimeout(applyView, 0); });
  });
})();
