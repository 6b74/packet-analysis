/* Turns the baked page into a Wireshark-style window: list on top, details and bytes below.
   All content is static markup from tools/build.py. With scripts off it reads top to bottom. */
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var all = function (sel, el) { return Array.prototype.slice.call((el || document).querySelectorAll(sel)); };
  function make(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; if (tag === "button") n.type = "button"; return n; }

  var root = document.documentElement, DATA = JSON.parse($("matches").textContent);
  var q = $("q"), list = $("list"), panes = $("panes"), details = $("details"), bytes = $("bytes");
  var FIRST = "connection-attempts-without-a-reply-yet", narrow = window.matchMedia("(max-width: 900px)");
  var pkts = all(".pkt").map(function (li) {
    return { li: li, id: li.id, kind: li.dataset.kind, row: li.querySelector(".row"), body: li.querySelector(".body"), text: li.textContent.toLowerCase() };
  });
  var byId = {}; pkts.forEach(function (p) { byId[p.id] = p; });
  var kind = "all", open = null, shown = pkts, words = [];

  // ---- copy ----
  // Quoted for a POSIX shell, so a filter with spaces, quotes or parentheses pastes as one argument.
  function sh(s) { return "'" + s.replace(/'/g, "'\\''") + "'"; }
  var RUN = { display: ["copy for tshark", function (f) { return "tshark -r file.pcapng -Y " + sh(f); }], bpf: ["copy for tcpdump", function (f) { return "tcpdump -nn -r file.pcapng " + sh(f); }] };
  function copy(btn, text) {
    var was = btn.dataset.label || (btn.dataset.label = btn.textContent);
    function say(t) { btn.textContent = t; setTimeout(function () { btn.textContent = was; }, 1200); }
    try { navigator.clipboard.writeText(text).then(function () { say("copied"); }, function () { say("select it instead"); }); } catch (e) { say("select it instead"); }
  }
  all(".cmd").forEach(function (cmd) {
    var text = cmd.querySelector("code").textContent, run = RUN[cmd.dataset.lang];
    cmd.querySelector(".copy").addEventListener("click", function (e) { copy(e.target, text); });
    if (run) { var b = make("button", "run", run[0]); b.addEventListener("click", function () { copy(b, run[1](text)); }); cmd.append(b); }
  });

  // ---- bytes pane ----
  function bytesFor(cmd) {
    var text = cmd.querySelector("code").textContent, lang = cmd.dataset.lang;
    return lang === "command" ? DATA.commands[text] : (DATA[lang] || {})[text];
  }
  function hex(n, w) { return n.toString(16).padStart(w, "0"); }
  function drawBytes(cmd) {
    all(".cmd", details).forEach(function (c) { c.classList.toggle("shown", c === cmd && all(".cmd", details).length > 1); });
    bytes.replaceChildren(); bytes.scrollTop = 0;
    if (cmd.dataset.lang === "command") return drawOutput(bytesFor(cmd));
    var m = bytesFor(cmd), about = make("div", "about");
    if (!m) { about.append(make("p", "", "The test capture has no packet that matches this filter. The syntax is still checked.")); bytes.append(about); return; }
    var f = DATA.frames[m.frame], data = f.hex.match(/../g);
    about.append(make("p", "", "Frame " + m.frame + " of " + DATA.total + " in the test capture. " + (m.count === 1 ? "It is the only packet this filter matches." : "This filter matches " + m.count + " packets.")),
      make("p", "line", f.info[0] + "  " + f.info[1] + " → " + f.info[2] + "  " + f.info[3]));
    if (!m.bytes.length) about.append(make("p", "", "No bytes are marked: this tests the whole packet, the conversation, or a value worked out from them."));
    bytes.append(about);
    var dump = make("div", "dump"), fields = make("div", "fields"), cells = [];
    function paint() {
      // 16 bytes a row when they fit, else 8
      var probe = make("span", "", "0"); dump.replaceChildren(probe);
      var per = (bytes.clientWidth - 30) / probe.getBoundingClientRect().width >= 74 ? 16 : 8;
      dump.replaceChildren(); cells = data.map(function () { return []; });
      for (var i = 0; i < data.length; i += per) {
        dump.append(make("i", "", hex(i, 4) + "  "));
        for (var pass = 0; pass < 2; pass++) {
          for (var j = i; j < i + per; j++) {
            if (j >= data.length) { if (!pass) dump.append(j === i + 7 && per === 16 ? "    " : "   "); continue; }
            var code = parseInt(data[j], 16), on = m.bytes.some(function (b) { return j >= b[1] && j < b[1] + b[2]; });
            var c = make(on ? "mark" : "span", "", pass ? (code > 31 && code < 127 ? String.fromCharCode(code) : ".") : data[j]);
            cells[j].push(c); dump.append(c); if (!pass) dump.append(j === i + 7 && per === 16 ? "  " : " ");
          }
          if (!pass) dump.append(" ");
        }
        dump.append("\n");
      }
      if (f.size > data.length) dump.append(make("i", "", "first " + data.length + " of " + f.size + " bytes"));
    }
    paint();
    m.bytes.forEach(function (b) {
      var last = b[1] + b[2] - 1, btn = make("button", "", b[0] + "  " + (b[2] > 1 ? "bytes " + b[1] + "-" + last : "byte " + b[1]));
      function only(yes) { dump.classList.toggle("one", yes); cells.forEach(function (cs, n) { cs.forEach(function (c) { c.classList.toggle("hot", yes && n >= b[1] && n <= last); }); }); }
      btn.setAttribute("aria-pressed", "false");
      btn.addEventListener("click", function () {
        var yes = btn.getAttribute("aria-pressed") !== "true";
        all("button", fields).forEach(function (x) { x.setAttribute("aria-pressed", "false"); });
        btn.setAttribute("aria-pressed", String(yes)); only(yes);
      });
      fields.append(btn);
    });
    bytes.append(fields, dump);
    redraw = function () { all("button", fields).forEach(function (x) { x.setAttribute("aria-pressed", "false"); }); dump.classList.remove("one"); paint(); };
  }
  var redraw = null;
  function drawOutput(o) {
    var about = make("div", "about");
    about.append(make("p", "", "Output on the test capture" + (o.more ? ", first " + o.lines.length + " of " + (o.lines.length + o.more) + " lines." : ".")));
    bytes.append(about, make("pre", "out", o.lines.join("\n")));
  }

  // ---- selecting ----
  function close() {
    if (!open) return;
    open.li.append(open.body); open.li.classList.remove("on"); open.row.removeAttribute("aria-current");
    open = null;
  }
  function select(p, opts) {
    opts = opts || {};
    if (open !== p) {
      close(); open = p; redraw = null;
      p.li.classList.add("on"); p.row.setAttribute("aria-current", "true");
      var title = make("h2", "title", p.row.querySelector(".i").textContent), back = make("button", "", "Back to list");
      title.append(make("span", "", p.row.querySelector(".k").textContent + ", " + p.row.querySelector(".p").textContent)); back.addEventListener("click", leave); title.prepend(back);
      details.replaceChildren(title, p.body);
      all("#" + p.kind + " .tip").forEach(function (t) {
        if (t.dataset.tool && t.dataset.tool !== p.row.querySelector(".p").textContent) return;
        var n = make("details", "node"); n.append(make("summary", "", "Good to know"), t.firstElementChild.cloneNode(true)); details.append(n);
      });
      var cmds = all(".cmd", p.body).filter(function (c) { return c.dataset.lang !== "command" || bytesFor(c); });
      panes.hidden = false; panes.classList.toggle("wide", !cmds.length);
      details.scrollTop = panes.scrollTop = 0; bytes.replaceChildren();
      if (cmds.length) drawBytes(cmds.filter(function (c) { var m = bytesFor(c); return m && (m.lines || m.bytes.length); })[0] || cmds[0]);
      markRows();
    }
    if (!opts.quiet) panes.classList.add("open");
    if (opts.scroll !== false) p.row.scrollIntoView({ block: "nearest" });
    if (opts.focus) p.row.focus({ preventScroll: true });
    if (!opts.quiet && location.hash !== "#" + p.id) history.replaceState(null, "", "#" + p.id);
  }
  function leave() { panes.classList.remove("open"); if (open) open.row.focus(); }
  function markRows() { all("tbody tr", details).forEach(function (tr) { var t = tr.textContent.toLowerCase(); tr.classList.toggle("hit", words.length > 0 && words.some(function (w) { return t.indexOf(w) >= 0; })); }); }
  details.addEventListener("click", function (e) {
    var cmd = e.target.closest(".cmd");
    if (cmd && !e.target.closest("button") && !String(getSelection()) && (cmd.dataset.lang !== "command")) drawBytes(cmd);
  });

  // ---- filtering ----
  function apply() {
    words = q.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    var hits = pkts.filter(function (p) { return words.every(function (w) { return p.text.indexOf(w) >= 0; }); });
    shown = hits.filter(function (p) { return kind === "all" || p.kind === kind; });
    pkts.forEach(function (p) { p.li.hidden = true; }); shown.forEach(function (p) { p.li.hidden = false; });
    all(".tabs a").forEach(function (a) {
      var k = a.getAttribute("href").slice(1), n = k === "all" ? hits.length : hits.filter(function (p) { return p.kind === k; }).length;
      if (!a.lastElementChild) a.append(make("b", "")); a.lastElementChild.textContent = n;
      if (k === kind) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current");
    });
    q.parentNode.className = "filterbar" + (words.length ? shown.length ? " good" : " none" : "");
    $("clear").hidden = !q.value; $("none").hidden = shown.length > 0;
    $("count").textContent = "Entries: " + pkts.length + (shown.length < pkts.length ? "  Displayed: " + shown.length + " (" + (100 * shown.length / pkts.length).toFixed(1) + "%)" : "");
    markRows();
  }
  function setKind(k) { kind = k; apply(); list.scrollTop = 0; if (shown.length && shown.indexOf(open) < 0) select(shown[0], { quiet: true, scroll: false }); }
  q.addEventListener("input", function () {
    apply(); list.scrollTop = 0;
    if (shown.length && shown.indexOf(open) < 0) select(shown[0], { quiet: true, scroll: false });
  });
  $("clear").addEventListener("click", function () { q.value = ""; apply(); q.focus(); if (open && !narrow.matches) select(open); });

  // ---- links, keys ----
  document.querySelector(".tabs").addEventListener("click", function (e) {
    var a = e.target.closest("a"); if (!a) return;
    e.preventDefault(); history.replaceState(null, "", a.getAttribute("href")); setKind(a.getAttribute("href").slice(1));
  });
  list.addEventListener("click", function (e) {
    var row = e.target.closest(".pkt > .row"); if (!row || e.ctrlKey || e.metaKey || e.shiftKey) return;
    e.preventDefault(); select(byId[row.parentNode.id], { focus: true });
  });
  function go() {
    var id = decodeURIComponent(location.hash.slice(1));
    if (byId[id]) { if (byId[id].li.hidden) { q.value = ""; kind = "all"; apply(); } select(byId[id]); }
    else if (document.querySelector('.tabs a[href="#' + (window.CSS ? CSS.escape(id) : "all") + '"]')) setKind(id);
    else if (!open) select(byId[FIRST] || pkts[0], { quiet: true });
  }
  document.addEventListener("keydown", function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    var typing = e.target === q, inList = list.contains(e.target) || e.target === document.body;
    if (e.key === "/" && !typing) { e.preventDefault(); panes.classList.remove("open"); q.focus(); q.select(); }
    else if (e.key === "Escape" && panes.classList.contains("open") && narrow.matches) leave();
    else if (e.key === "Escape" && typing) { if (q.value) { q.value = ""; apply(); } else if (open) open.row.focus(); }
    else if (e.key === "Enter" && typing && shown.length) select(shown.indexOf(open) >= 0 ? open : shown[0], { focus: true });
    else if (inList && !typing || typing && e.key === "ArrowDown") {
      var step = { ArrowDown: 1, j: 1, ArrowUp: -1, k: -1 }[e.key], i = shown.indexOf(open);
      if (step && shown.length) { e.preventDefault(); select(shown[Math.max(0, Math.min(shown.length - 1, i + step))], { focus: true, quiet: narrow.matches }); }
      else if (e.key === "c" && open && open.body.querySelector(".copy")) open.body.querySelector(".copy").click();
    }
  });
  window.addEventListener("hashchange", go);

  // ---- checklist, kept in this browser only ----
  var KEY = "pkt_index_checks_v2", state = {}, boxes = all('#checklist input[type="checkbox"]'), progress = $("progress");
  try { state = JSON.parse(localStorage.getItem(KEY) || "{}"); } catch (e) { state = {}; }
  function tally() { progress.textContent = boxes.filter(function (b) { return b.checked; }).length + " of " + boxes.length + " done"; }
  boxes.forEach(function (b) {
    var id = b.id.replace(/^chk-/, "");
    b.checked = !!state[id];
    b.addEventListener("change", function () { state[id] = b.checked; try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) { /* storage unavailable */ } tally(); });
  });
  tally();

  // ---- printing puts every entry back in the page ----
  var printing = null;
  window.addEventListener("beforeprint", function () { printing = open; close(); root.classList.remove("app"); panes.hidden = true; });
  window.addEventListener("afterprint", function () { root.classList.add("app"); if (printing) select(printing, { quiet: true }); });

  var width = 0;
  if (window.ResizeObserver) new ResizeObserver(function () { if (bytes.clientWidth !== width) { width = bytes.clientWidth; if (redraw && width) redraw(); } }).observe(bytes);

  root.classList.add("app");
  apply(); go();
})();
