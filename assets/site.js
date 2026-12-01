/* Behavior for the baked page. All content is static markup written by
   tools/build.py from data/*.json; this adds copy buttons, search, and
   per-browser checklist state. The page reads fully without it. */
(function () {
  "use strict";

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

  // checklist: progress kept in this browser only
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

  // search: hide non-matching entries and sections left empty
  var q = document.getElementById("q");
  var count = document.getElementById("count");
  if (q) q.addEventListener("input", function () {
    var term = q.value.trim().toLowerCase();
    var entries = document.querySelectorAll(".entry");
    var shown = 0;
    entries.forEach(function (el) {
      var match = !term || el.textContent.toLowerCase().indexOf(term) !== -1;
      el.classList.toggle("hidden", !match);
      if (match) shown++;
    });
    document.querySelectorAll("section").forEach(function (sec) {
      if (sec.querySelector(".entry")) sec.classList.toggle("hidden", !sec.querySelector(".entry:not(.hidden)"));
    });
    count.textContent = term ? shown + " of " + entries.length + " entries match" : "";
  });
})();
