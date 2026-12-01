(function () {
  "use strict";

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === "class") node.className = attrs[k];
        else node.setAttribute(k, attrs[k]);
      });
    }
    (children || []).forEach(function (c) {
      if (c === null || c === undefined) return;
      node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }

  function copyButton(text) {
    var btn = el("button", { type: "button", class: "copy", "aria-label": "Copy to clipboard" }, ["copy"]);
    btn.addEventListener("click", function () {
      try {
        navigator.clipboard.writeText(text).then(function () {
          btn.textContent = "copied";
          setTimeout(function () { btn.textContent = "copy"; }, 1200);
        }, function () { btn.textContent = "select"; });
      } catch (e) { btn.textContent = "select"; }
    });
    return btn;
  }

  function codeLine(text) {
    return el("div", { class: "cmd" }, [el("code", null, [text]), copyButton(text)]);
  }

  function groupBy(items, key) {
    var order = [], map = {};
    items.forEach(function (it) {
      var g = it[key] || "General";
      if (!map[g]) { map[g] = []; order.push(g); }
      map[g].push(it);
    });
    return order.map(function (g) { return { name: g, items: map[g] }; });
  }

  function table(columns, rows) {
    var thead = el("thead", null, [el("tr", null, columns.map(function (c) { return el("th", null, [c]); }))]);
    var tbody = el("tbody", null, rows.map(function (r) {
      return el("tr", { class: "entry" }, r.map(function (cell) {
        return el("td", null, [cell]);
      }));
    }));
    return el("table", null, [thead, tbody]);
  }

  function filterCell(filters) {
    var wrap = el("div", null, []);
    filters.forEach(function (f) { wrap.appendChild(codeLine(f)); });
    return wrap;
  }

  function renderFilterGroups(target, items, cols) {
    groupBy(items, "group").forEach(function (g) {
      var h = el("h3", null, [g.name]);
      var rows = g.items.map(function (it) {
        var noteCell = el("span", null, [it.note || ""]);
        return cols === "bpf" || cols === "wireshark"
          ? [it.goal, filterCell(it.filters), noteCell]
          : [it.goal, codeLine(it.command), noteCell];
      });
      var head = cols === "tshark" ? ["Goal", "Command", "Note"] : ["Goal", "Filter", "Note"];
      target.appendChild(h);
      target.appendChild(table(head, rows));
    });
  }

  function renderConcepts(target, concepts) {
    concepts.forEach(function (c) {
      var card = el("article", { class: "card entry", id: c.id }, [el("h3", null, [c.title])]);
      if (c.hex) card.appendChild(el("pre", { class: "hex", "aria-label": "Hex dump" }, [c.hex]));
      c.body.forEach(function (p) { card.appendChild(el("p", null, [p])); });
      if (c.look_for && c.look_for.length) {
        card.appendChild(el("p", { class: "note" }, ["Look for:"]));
        var ul = el("ul", { class: "look" }, c.look_for.map(function (x) { return el("li", null, [x]); }));
        card.appendChild(ul);
      }
      [["filters", "Display filters"], ["bpf", "BPF"]].forEach(function (pair) {
        var list = (c[pair[0]] || []).filter(function (f) { return f.indexOf("<") === -1; });
        if (!list.length) return;
        card.appendChild(el("p", { class: "note" }, [pair[1] + ":"]));
        list.forEach(function (f) { card.appendChild(codeLine(f)); });
      });
      target.appendChild(card);
    });
  }

  function looksLikeFilter(s) {
    return s.indexOf("<") === -1 && (/[=<>!&|]/.test(s) || /^[a-z]+\./.test(s));
  }

  function renderPatterns(target, patterns) {
    var rows = patterns.map(function (p) {
      var cell = el("div", null, []);
      p.start.forEach(function (s) {
        cell.appendChild(looksLikeFilter(s) ? codeLine(s) : el("span", { class: "note" }, [s]));
      });
      return [p.pattern, p.indicators, cell];
    });
    target.appendChild(table(["Pattern", "Indicators", "Start here"], rows));
  }

  function renderZeek(target, tables) {
    tables.filter(function (t) { return t.title === "Zeek and Suricata reference"; }).forEach(function (t) {
      target.appendChild(table(t.columns, t.rows));
    });
  }

  function renderHeaders(target, tables) {
    tables.filter(function (t) { return t.title !== "Zeek and Suricata reference"; }).forEach(function (t) {
      target.appendChild(el("h3", null, [t.title]));
      target.appendChild(table(t.columns, t.rows));
    });
  }

  function renderChecklist(target, items) {
    var KEY = "pkt_index_checks_v2";
    var state = {};
    try { state = JSON.parse(localStorage.getItem(KEY) || "{}"); } catch (e) { state = {}; }
    var progress = document.getElementById("progress");
    function update() {
      var done = items.filter(function (i) { return !!state[i.id]; }).length;
      progress.textContent = done + " of " + items.length + " complete";
    }
    items.forEach(function (it) {
      var box = el("input", { type: "checkbox", id: "chk-" + it.id });
      box.checked = !!state[it.id];
      box.addEventListener("change", function () {
        state[it.id] = box.checked;
        try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) { /* storage unavailable */ }
        update();
      });
      target.appendChild(el("div", { class: "check entry" }, [box, el("label", { for: "chk-" + it.id }, [it.text])]));
    });
    update();
  }

  function loadJSON(name) {
    return fetch("data/" + name, { cache: "no-cache" }).then(function (r) {
      if (!r.ok) throw new Error(name + ": " + r.status);
      return r.json();
    });
  }

  Promise.all([
    loadJSON("wireshark.json"), loadJSON("bpf.json"), loadJSON("tshark.json"),
    loadJSON("headers.json"), loadJSON("patterns.json"), loadJSON("concepts.json"),
    loadJSON("checklist.json"), loadJSON("meta.json")
  ]).then(function (d) {
    var meta = d[7];
    document.getElementById("meta").textContent =
      "Verified against tshark " + meta.verified_with.tshark + " and tcpdump " + meta.verified_with.tcpdump +
      ". Last verified " + meta.last_verified + ".";
    renderConcepts(document.getElementById("concepts-body"), d[5]);
    renderFilterGroups(document.getElementById("wireshark-body"), d[0], "wireshark");
    renderFilterGroups(document.getElementById("bpf-body"), d[1], "bpf");
    renderFilterGroups(document.getElementById("tshark-body"), d[2], "tshark");
    renderHeaders(document.getElementById("headers-body"), d[3]);
    renderZeek(document.getElementById("zeek-body"), d[3]);
    renderPatterns(document.getElementById("patterns-body"), d[4]);
    renderChecklist(document.getElementById("checklist-body"), d[6]);
    wireSearch();
  }).catch(function (err) {
    var msg = el("p", { class: "caveat" }, ["Could not load index data (" + err.message + "). Serve this folder over HTTP; opening the file directly will not load the JSON."]);
    document.querySelector(".wrap").insertBefore(msg, document.querySelector("section"));
  });

  function wireSearch() {
    var q = document.getElementById("q");
    var count = document.getElementById("count");
    q.addEventListener("input", function () {
      var term = q.value.trim().toLowerCase();
      var entries = document.querySelectorAll(".entry");
      var shown = 0;
      entries.forEach(function (e) {
        var match = !term || e.textContent.toLowerCase().indexOf(term) !== -1;
        e.classList.toggle("hidden", !match);
        if (match) shown++;
      });
      document.querySelectorAll("section").forEach(function (sec) {
        var anyVisible = sec.querySelector(".entry:not(.hidden)");
        var hasEntries = sec.querySelector(".entry");
        if (hasEntries) sec.classList.toggle("hidden", !anyVisible);
      });
      count.textContent = term ? shown + " of " + entries.length + " entries match" : "";
    });
  }
})();
