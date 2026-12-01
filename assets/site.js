/* Behavior for the baked page. All content is static markup written by
   tools/build.py from data/*.json; this adds copy buttons, search with the
   / and Esc keys, collapsed-concept handling, sticky offsets, and per-browser
   proficiency state. The page reads fully without it. */
(function () {
  "use strict";
  var root = document.documentElement;

  // sticky offsets: the toolbar sits under the top bar, and section jumps land
  // below both, whatever the header wraps to
  var top = document.querySelector("header.top");
  var bar = document.querySelector(".toolbar");
  function syncOffsets() {
    if (top) root.style.setProperty("--top", top.offsetHeight + "px");
    if (bar) root.style.setProperty("--bar", bar.offsetHeight + "px");
  }
  syncOffsets();
  if (window.ResizeObserver) {
    var ro = new ResizeObserver(syncOffsets);
    if (top) ro.observe(top);
    if (bar) ro.observe(bar);
  } else {
    window.addEventListener("resize", syncOffsets);
  }

  // copy: each button copies the code element beside it
  document.querySelectorAll(".cmd button.copy").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var code = btn.parentNode.querySelector("code");
      if (!code) return;
      try {
        navigator.clipboard.writeText(code.textContent).then(function () {
          btn.textContent = "copied";
          setTimeout(function () { btn.textContent = "copy"; }, 1200);
        }, function () { btn.textContent = "select"; });
      } catch (e) { btn.textContent = "select"; }
    });
  });

  // proficiencies: progress kept in this browser only
  var KEY = "pkt_index_checks_v2";
  var state = {};
  try { state = JSON.parse(localStorage.getItem(KEY) || "{}"); } catch (e) { state = {}; }
  var boxes = document.querySelectorAll('#checklist-body input[type="checkbox"]');
  var progress = document.getElementById("progress");
  function update() {
    var done = 0;
    boxes.forEach(function (b) { if (b.checked) done++; });
    if (progress) progress.textContent = done + " of " + boxes.length + " complete";
  }
  boxes.forEach(function (box) {
    var id = box.id.replace(/^chk-/, "");
    box.checked = !!state[id];
    box.addEventListener("change", function () {
      state[id] = box.checked;
      try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) { /* storage unavailable */ }
      update();
    });
  });
  update();

  // collapsed concepts: open one when a link or hash points into it
  function openTarget() {
    var id = decodeURIComponent(location.hash.slice(1));
    var el = id && document.getElementById(id);
    var d = el && (el.tagName === "DETAILS" ? el : el.closest("details"));
    if (d && !d.open) { d.open = true; el.scrollIntoView(); }
  }
  window.addEventListener("hashchange", openTarget);
  openTarget();

  // print everything, then put collapsed concepts back
  var printOpened = [];
  window.addEventListener("beforeprint", function () {
    printOpened = [];
    document.querySelectorAll("details.card:not([open])").forEach(function (d) { d.open = true; printOpened.push(d); });
  });
  window.addEventListener("afterprint", function () {
    printOpened.forEach(function (d) { d.open = false; });
    printOpened = [];
  });

  // search
  var q = document.getElementById("q");
  var count = document.getElementById("count");
  var entries = document.querySelectorAll(".entry");
  var details = document.querySelectorAll("details.card");
  var saved = null; // open state of each concept before a search began

  function apply() {
    var term = q.value.trim().toLowerCase();
    if (term && saved === null) {
      saved = [];
      details.forEach(function (d) { saved.push(d.open); });
    }
    var shown = 0;
    entries.forEach(function (el) {
      var match = !term || el.textContent.toLowerCase().indexOf(term) !== -1;
      el.classList.toggle("hidden", !match);
      if (match) shown++;
    });
    if (term) {
      // a concept matched only in its collapsed body: open it so the hit is visible
      details.forEach(function (d) { if (!d.classList.contains("hidden")) d.open = true; });
    } else if (saved !== null) {
      details.forEach(function (d, i) { d.open = saved[i]; });
      saved = null;
    }
    document.querySelectorAll("section").forEach(function (sec) {
      if (sec.querySelector(".entry")) sec.classList.toggle("hidden", !sec.querySelector(".entry:not(.hidden)"));
    });
    count.textContent = term ? shown + " of " + entries.length + " match" : "";
  }

  if (q) {
    q.addEventListener("input", apply);
    q.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        ev.preventDefault();
        q.value = "";
        apply();
        q.blur();
      }
    });
    // "/" focuses search unless the user is typing somewhere
    document.addEventListener("keydown", function (ev) {
      if (ev.key !== "/" || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      var t = ev.target;
      var tag = (t && t.tagName) || "";
      if (/^(INPUT|TEXTAREA|SELECT)$/.test(tag) || (t && t.isContentEditable)) return;
      ev.preventDefault();
      q.focus();
      q.select();
    });
  }
})();
